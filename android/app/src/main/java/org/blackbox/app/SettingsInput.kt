package org.blackbox.app

/**
 * The reading of the numbers that the settings screen writes.
 *
 * The screen used to correct the numbers in silence: a shard count that
 * was too small was raised to two, a count that was too large was cut to
 * eight and a text that was not a number became the default.  The engine
 * then ran with numbers that were not the ones on the screen, and the
 * user had no way of knowing it.
 *
 * The numbers are read as they are written now.  A value that the core
 * cannot honour is named, and the engine is not restarted with a value
 * that the user did not ask for.  The upper bound of the shards is left
 * to the core: it knows it, and its refusal is shown with its reason.
 */
object SettingsInput {

    /**
     * The smallest number of shards that the split PIR can work with.
     *
     * The split PIR is only private with two independent operators: one
     * operator sees the whole query and therefore the keyword.  The
     * number is written on the screen as well.
     */
    const val MINIMUM_SHARDS = 2

    /** The reading of the fields of the settings screen. */
    sealed interface Reading {

        /** The numbers that the core can work with. */
        data class Valid(
            val shards: Int,
            val jitterRate: Double,
            val coverFrames: Int
        ) : Reading

        /** The reason why the numbers cannot be used. */
        data class Invalid(val reason: String) : Reading
    }

    /**
     * The smallest level of cover traffic that the core accepts.
     *
     * The core refuses a level of one: every message would be a session of
     * its own, and the count of the frames would follow the transfer
     * again.  Zero is not a level, it is the absence of cover traffic.
     */
    const val MINIMUM_COVER_FRAMES = 2

    /**
     * Read the numbers of the settings screen.
     *
     * @param shards the text of the field of the index shards.
     * @param jitter the text of the field of the messages per second.
     * @param cover the text of the field of the cover frames of a session.
     */
    fun read(shards: String, jitter: String, cover: String = "0"): Reading {
        val count = shards.trim().toIntOrNull()
            ?: return Reading.Invalid("the number of the index shards has to be a whole number")
        if (count < MINIMUM_SHARDS) {
            return Reading.Invalid(
                "the split PIR needs two independent operators, " +
                    "at least $MINIMUM_SHARDS index shards are needed"
            )
        }
        val rate = jitter.trim().toDoubleOrNull()
            ?: return Reading.Invalid("the number of messages per second has to be a number")
        if (!rate.isFinite()) {
            return Reading.Invalid("the number of messages per second has to be a finite number")
        }
        if (rate < 0.0) {
            return Reading.Invalid("the number of messages per second cannot be negative")
        }
        val frames = cover.trim().toIntOrNull()
            ?: return Reading.Invalid("the cover frames of a session have to be a whole number")
        if (frames == 1) {
            return Reading.Invalid(
                "a session of one cover frame makes every message a session of its own, " +
                    "leave it at zero or ask for at least $MINIMUM_COVER_FRAMES"
            )
        }
        if (frames < 0) {
            return Reading.Invalid("the cover frames of a session cannot be negative")
        }
        return Reading.Valid(count, rate, frames)
    }
}

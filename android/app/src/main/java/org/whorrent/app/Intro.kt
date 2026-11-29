package org.whorrent.app

/**
 * The rules of the intro of the client.
 *
 * The intro is the target of the start of the client: it shows the mark of
 * the project once, on the very first start of an installation, and it
 * hands over to the client.  It must never keep the client hostage, so it
 * gives up after [TIMEOUT_MILLIS] even when the animation does not arrive
 * or does not finish.
 */
object Intro {

    /** How long the intro may take before the client goes on without it. */
    const val TIMEOUT_MILLIS: Long = 8_000L

    /** The name of the flag that remembers that the intro was shown. */
    const val PREFERENCE_SEEN: String = "brand_intro_seen"

    /**
     * Whether the intro has to be shown.
     *
     * @param seen whether the intro was already shown on this device
     */
    fun shouldShow(seen: Boolean): Boolean = !seen
}

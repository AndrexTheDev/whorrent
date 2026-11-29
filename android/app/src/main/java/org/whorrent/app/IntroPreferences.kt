package org.whorrent.app

import android.content.Context

/**
 * Remembers that the intro of the client was already shown.
 *
 * The flag lives in the preferences of the application, therefore the intro
 * is shown once per installation and never again.
 */
class IntroPreferences(context: Context) {

    private val preferences = context.applicationContext
        .getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE)

    /** Whether the intro was already shown on this device. */
    fun wasShown(): Boolean = preferences.getBoolean(Intro.PREFERENCE_SEEN, false)

    /** Remembers that the intro was shown. */
    fun markShown() {
        preferences.edit().putBoolean(Intro.PREFERENCE_SEEN, true).apply()
    }

    private companion object {
        const val FILE_NAME = "whorrent_intro"
    }
}

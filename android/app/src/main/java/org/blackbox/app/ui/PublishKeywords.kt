package org.blackbox.app.ui

/**
 * The words for the blind search of a publication.
 *
 * The bridge takes a JSON array and the screen takes the text of one
 * field.  The conversion lives here and not in a composable, so that it
 * can be proved without a screen: a word that is not escaped would break
 * the array, and an array that the core cannot read refuses the whole
 * publication.
 */
object PublishKeywords {

    /**
     * The JSON array of the words that the user typed.
     *
     * The words are separated by commas, spaces, tabs and line breaks: a
     * user who types "film, documentary" and a user who types
     * "film documentary" mean the same two words.  A word that appears
     * twice is sent once - two identical words would take two slots of the
     * keyword directory and hide each other - and the core normalises the
     * word again before it is indexed.
     */
    fun of(raw: String): String {
        val words = raw
            .split(',', ' ', '\n', '\t')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
        return words.joinToString(prefix = "[", postfix = "]") { word ->
            "\"" + word.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
        }
    }
}

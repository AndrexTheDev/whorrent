package org.blackbox.app.ui

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The words that the user types on the screen of the publications.
 *
 * The bridge takes a JSON array, and the screen takes the text of one
 * field.  A word that is not escaped would break the array, and an array
 * that the core cannot read refuses the whole publication - so the
 * conversion is proved here and not only in the field.
 */
class PublishKeywordsTest {

    private fun words(raw: String): List<String> {
        val json = PublishKeywords.of(raw)
        val array = JSONArray(json)
        return (0 until array.length()).map { array.getString(it) }
    }

    @Test
    fun `commas and spaces separate the words`() {
        assertEquals(listOf("film", "documentary"), words("film, documentary"))
        assertEquals(listOf("film", "documentary"), words("film documentary"))
        assertEquals(listOf("film", "documentary", "archive"), words(" film ,documentary  archive "))
    }

    @Test
    fun `an empty field is an empty array`() {
        assertEquals("[]", PublishKeywords.of(""))
        assertEquals("[]", PublishKeywords.of("   ,  "))
    }

    @Test
    fun `a repeated word is indexed once`() {
        // Two identical words would take two slots of the keyword directory
        // and hide each other: the word names one place, not two.
        assertEquals(listOf("film"), words("film film film"))
        assertEquals(listOf("film"), words("film, film"))
    }

    @Test
    fun `a quote or a backslash does not break the array`() {
        // The words travel as a JSON array: a quote or a backslash that is
        // not escaped would break the document, and the core would refuse
        // the whole publication.
        // A word is one token: the separators are commas, spaces, tabs and
        // line breaks, so the quote and the backslash are inside a word.
        val quoted = "he\"llo"
        val slashed = "back\\slash"
        assertEquals(listOf(quoted, slashed), words("$quoted, $slashed"))
    }
}

package org.blackbox.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * The reasons of the failures belong to the subject that produced them.
 *
 * The client used to keep one reason for all of them.  A failed read of
 * the transfers then said on the screen of the search that the search
 * did not answer, and a search that was refused said on the screen of
 * the transfers that the list of the transfers could not be read.  The
 * user read a reason that belonged to another operation and had no way
 * of knowing that.
 */
class ScreenFailuresTest {

    @Test
    fun a_reason_belongs_to_its_own_subject() {
        val failures = ScreenFailures()
        failures.record(FailureTopic.TRANSFER_LIST, "the list could not be read")

        assertEquals(
            "the reason of the transfers must be on the transfers",
            "the list could not be read",
            failures.of(FailureTopic.TRANSFER_LIST).value
        )
        assertNull(
            "the reason of the transfers must not be on the search",
            failures.of(FailureTopic.SEARCH).value
        )
        assertNull(
            "the reason of the transfers must not be on the diagnostics",
            failures.of(FailureTopic.DIAGNOSTICS).value
        )
    }

    @Test
    fun a_reason_replaces_the_reason_of_the_last_failure() {
        val failures = ScreenFailures()
        failures.record(FailureTopic.SEARCH, "the first search did not answer")
        failures.record(FailureTopic.SEARCH, "the second search did not answer")
        assertEquals(
            "the user reads the reason of the last failure",
            "the second search did not answer",
            failures.of(FailureTopic.SEARCH).value
        )
    }

    @Test
    fun a_forgotten_reason_leaves_the_other_subjects_alone() {
        val failures = ScreenFailures()
        failures.record(FailureTopic.SEARCH, "the search did not answer")
        failures.record(FailureTopic.TRANSFER_COMMAND, "the pause was refused")
        failures.forget(FailureTopic.SEARCH)

        assertNull(
            "the reason of the search must be gone",
            failures.of(FailureTopic.SEARCH).value
        )
        assertEquals(
            "the reason of the command must stay",
            "the pause was refused",
            failures.of(FailureTopic.TRANSFER_COMMAND).value
        )
    }

    @Test
    fun a_new_engine_forgets_every_reason() {
        // The reasons belong to the engine that produced them: a restart
        // replaces the engine, and the reasons of the old one must not
        // stay on the screen of the new one.
        val failures = ScreenFailures()
        failures.record(FailureTopic.SEARCH, "the search did not answer")
        failures.record(FailureTopic.DIAGNOSTICS, "the diagnostics could not be read")
        failures.record(FailureTopic.START, "the engine refused to start")
        failures.forgetAll()

        for (topic in FailureTopic.values()) {
            assertNull(
                "the reason of ${topic.name} must be gone",
                failures.of(topic).value
            )
        }
    }

    @Test
    fun every_subject_has_its_own_reason() {
        // Two subjects may hold a reason at the same time: the read of
        // the transfers and the read of the diagnostics can both fail, and
        // neither of them may take the reason of the other.
        val failures = ScreenFailures()
        failures.record(FailureTopic.TRANSFER_LIST, "the list could not be read")
        failures.record(FailureTopic.DIAGNOSTICS, "the diagnostics could not be read")

        assertEquals(
            "the list could not be read",
            failures.of(FailureTopic.TRANSFER_LIST).value
        )
        assertEquals(
            "the diagnostics could not be read",
            failures.of(FailureTopic.DIAGNOSTICS).value
        )
    }
}

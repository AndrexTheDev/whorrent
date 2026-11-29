package org.blackbox.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The guard around the native library.
 *
 * The bridge is the only place where the client talks to the Rust core.
 * Its job is to turn the two ways a native call can fail into values, so
 * that the client shows a message instead of crashing.
 */
class NativeBridgeTest {

    @Test
    fun `a call that works hands over its value`() {
        val outcome = NativeBridge.call("version") { "0.1.0" }
        assertTrue(outcome is NativeBridge.Outcome.Ok)
        assertEquals("0.1.0", (outcome as NativeBridge.Outcome.Ok).value)
    }

    @Test
    fun `a missing library does not escape`() {
        val outcome = NativeBridge.call<String>("start") {
            throw UnsatisfiedLinkError("libblackbox_ffi.so")
        }
        assertTrue(outcome is NativeBridge.Outcome.Missing)
        val message = (outcome as NativeBridge.Outcome.Missing).message
        assertTrue(
            "the message does not name the library: $message",
            message.contains("libblackbox_ffi.so")
        )
    }

    @Test
    fun `a failing call does not escape`() {
        val outcome = NativeBridge.call<String>("pause") {
            throw IllegalStateException("the handle is unknown")
        }
        assertTrue(outcome is NativeBridge.Outcome.Failed)
        val message = (outcome as NativeBridge.Outcome.Failed).message
        assertTrue(
            "the message does not name the call: $message",
            message.contains("pause")
        )
        assertTrue(
            "the message does not carry the reason: $message",
            message.contains("the handle is unknown")
        )
    }

    @Test
    fun `a failure without a reason is still described`() {
        val outcome = NativeBridge.call<String>("tick") {
            throw IllegalStateException()
        }
        val message = (outcome as NativeBridge.Outcome.Failed).message
        assertTrue(
            "the message is empty: $message",
            message.contains("IllegalStateException")
        )
    }
}

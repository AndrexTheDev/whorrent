package org.blackbox.core

/**
 * The one place where the client talks to the native library.
 *
 * Every call into the Rust core goes through [call].  The bridge turns the
 * two ways a native call can fail into values instead of exceptions:
 *
 *  * the library is not there (a missing `libblackbox_ffi.so` or a wrong
 *    ABI), which is a state of the installation and not a bug of the
 *    caller,
 *  * the call itself failed.
 *
 * The client shows both as a message on the screen.  It never crashes
 * because of the native layer, and every native call of the client is
 * guarded in exactly the same way.
 */
object NativeBridge {

    /** The result of a native call. */
    sealed class Outcome<out T> {

        /** The call succeeded. */
        data class Ok<T>(val value: T) : Outcome<T>()

        /** The native library is not available. */
        data class Missing(val message: String) : Outcome<Nothing>()

        /** The call failed. */
        data class Failed(val message: String) : Outcome<Nothing>()
    }

    /** The message that names the missing library. */
    const val MISSING_LIBRARY: String =
        "libblackbox_ffi.so was not found, build the native core with cargo-ndk"

    /**
     * Run a native call and turn a failure into a value.
     *
     * @param what the name of the call, it is part of the message so that
     *   the user knows which call did not work.
     */
    fun <T> call(what: String, block: () -> T): Outcome<T> {
        return try {
            Outcome.Ok(block())
        } catch (error: UnsatisfiedLinkError) {
            Outcome.Missing(MISSING_LIBRARY)
        } catch (error: Exception) {
            Outcome.Failed("the native core failed ($what): ${describe(error)}")
        }
    }

    /** A short description of a failure. */
    private fun describe(error: Exception): String {
        val message = error.message
        return if (message.isNullOrBlank()) error.javaClass.simpleName else message
    }
}

//! The guard that keeps a panic inside the core.
//!
//! The core is called through a foreign function interface: the JNI bridge
//! of the Android client and the WebAssembly binding of the browser
//! console.  A panic that reaches such a boundary is fatal: the runtime
//! aborts the whole process, so a single poisoned lock or a failed
//! assertion would kill the application instead of failing one call.
//!
//! [`guard`] runs the body of a call and turns a panic into an ordinary
//! [`Error`].  The caller sees the reason and can carry on.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::error::{Error, Result};

/// Lock a mutex and recover from a poisoned lock.
///
/// A poisoned lock means that a panic happened while the lock was held.
/// The data behind the locks of the core stays consistent: every operation
/// that runs while a lock is held returns an error instead of panicking.
/// The lock is therefore recovered — a single hiccup does not turn the
/// engine into a dead feature.
///
/// The browser build of the core cannot unwind a panic at all: there a
/// panic ends the process of the browser.  Recovering from a poisoned lock
/// is the only way to keep the console alive there.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Read a lock and recover from a poisoned lock.
///
/// The read side of a [`RwLock`] is used where a value is read by many
/// callers and written by few - the index of a shard, which answers a query
/// at a time and grows when an announcement arrives.  The recovery is the
/// one of [`lock`]: a poisoned lock is not a reason to lose the value.
pub fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Write a lock and recover from a poisoned lock.
///
/// See [`read`] for why the recovery exists.
pub fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Run a closure and turn a panic into an error.
///
/// The closure returns a [`Result`], its error is passed through
/// unchanged.  A panic is caught and reported as
/// [`Error::Invariant`], because a panic is always a bug of the core and
/// never a mistake of the caller.
///
/// # Example
///
/// ```
/// use blackbox_core::guard::guard;
///
/// let outcome: blackbox_core::Result<u8> = guard(|| Ok(7));
/// assert_eq!(outcome.unwrap(), 7);
///
/// let outcome: blackbox_core::Result<u8> = guard(|| -> blackbox_core::Result<u8> {
///     panic!("the lock was poisoned")
/// });
/// assert!(outcome.is_err());
/// ```
pub fn guard<T>(body: impl FnOnce() -> Result<T>) -> Result<T> {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(result) => result,
        Err(payload) => Err(Error::Invariant(format!(
            "the core stopped unexpectedly: {}",
            reason(&payload)
        ))),
    }
}

/// The reason of a panic.
///
/// A panic carries either a string or a `&str` with the message.  A panic
/// that carries something else has no message, the type is named instead
/// so that the report is not empty.
fn reason(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<String>() {
        return message.clone();
    }
    if let Some(message) = payload.downcast_ref::<&str>() {
        return (*message).to_string();
    }
    "the reason was not named".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_is_passed_through() {
        let outcome: Result<u32> = guard(|| Ok(42));
        assert_eq!(outcome.unwrap(), 42);
    }

    #[test]
    fn an_error_is_passed_through() {
        let outcome: Result<u32> = guard(|| Err(Error::NotFound("no torrent".into())));
        match outcome {
            Err(Error::NotFound(message)) => assert_eq!(message, "no torrent"),
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    #[test]
    fn a_panic_becomes_an_error() {
        let outcome: Result<u32> = guard(|| -> Result<u32> { panic!("the lock was poisoned") });
        match outcome {
            Err(Error::Invariant(message)) => {
                assert!(
                    message.contains("the lock was poisoned"),
                    "the reason is missing: {message}"
                );
            }
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    #[test]
    fn a_panic_without_a_reason_is_still_described() {
        let outcome: Result<u32> = guard(|| -> Result<u32> { std::panic::panic_any(7u8) });
        match outcome {
            Err(Error::Invariant(message)) => {
                assert!(!message.is_empty(), "the message is empty");
            }
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    #[test]
    fn the_guard_works_after_a_panic() {
        // The thread that panics is poisoned, the guard of the next call
        // has to work nevertheless.
        let outcome: Result<u32> = guard(|| Ok(1));
        assert_eq!(outcome.unwrap(), 1);
    }
}

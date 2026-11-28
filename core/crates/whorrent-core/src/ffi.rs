//! Stable C ABI of the core.
//!
//! The same functions are used by the Android JNI bridge, by the command line
//! tool and by the browser based QA console (the crate is compiled to
//! `wasm32-unknown-unknown`, so the bindings avoid any runtime specific
//! dependency).
//!
//! Every function that returns text returns a pointer to a heap buffer and
//! writes the length into `out_len`.  The caller releases the buffer with
//! [`wh_free`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::engine::{Engine, EngineConfig};
use crate::error::Error;

static ENGINES: OnceLock<Mutex<HashMap<i64, Arc<Engine>>>> = OnceLock::new();
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn engines() -> &'static Mutex<HashMap<i64, Arc<Engine>>> {
    ENGINES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Allocate a buffer of `len` bytes that can be passed back to [`wh_free`].
#[no_mangle]
pub extern "C" fn wh_alloc(len: usize) -> *mut u8 {
    let mut buffer = vec![0u8; len].into_boxed_slice();
    let pointer = buffer.as_mut_ptr();
    std::mem::forget(buffer);
    pointer
}

/// Release a buffer that was returned by this library.
///
/// # Safety
///
/// The pointer has to be the pointer of a buffer that was returned by
/// [`wh_alloc`] or by one of the functions that return a buffer, and the
/// length has to be the length of that buffer.  A buffer that is released
/// twice, or a pointer that does not belong to this library, is undefined
/// behaviour.
#[no_mangle]
pub unsafe extern "C" fn wh_free(pointer: *mut u8, len: usize) {
    if pointer.is_null() {
        return;
    }
    let slice = std::slice::from_raw_parts_mut(pointer, len);
    drop(Box::from_raw(slice));
}

fn return_bytes(data: Vec<u8>, out_len: *mut usize) -> *mut u8 {
    let len = data.len();
    let mut boxed = data.into_boxed_slice();
    let pointer = boxed.as_mut_ptr();
    std::mem::forget(boxed);
    if !out_len.is_null() {
        unsafe {
            *out_len = len;
        }
    }
    pointer
}

fn return_json<T: serde::Serialize>(value: &T, out_len: *mut usize) -> *mut u8 {
    let data = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    return_bytes(data, out_len)
}

fn return_error(error: &Error, out_len: *mut usize) -> *mut u8 {
    let payload = serde_json::json!({
        "ok": false,
        "code": error.code(),
        "message": error.to_string(),
    });
    return_json(&payload, out_len)
}

/// The bytes of the caller as a slice.
///
/// # Safety
///
/// The pointer has to point to `len` readable bytes that stay valid for as
/// long as the slice lives.  A null pointer is an empty slice.
unsafe fn slice_from<'a>(pointer: *const u8, len: usize) -> &'a [u8] {
    if pointer.is_null() {
        return &[];
    }
    std::slice::from_raw_parts(pointer, len)
}

fn engine_of(handle: i64) -> Result<Arc<Engine>, Error> {
    let map = engines().lock().expect("engine registry poisoned");
    map.get(&handle)
        .cloned()
        .ok_or_else(|| Error::NotFound("unknown engine handle".into()))
}

/// Start an engine with the given JSON configuration.
///
/// Returns a positive handle or `-1` when the engine could not be started.
///
/// # Safety
///
/// The pointer has to point to `len` readable bytes that stay valid for
/// the duration of the call, and the pointer `out_len` has to point to a
/// writable `usize` that stays valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wh_engine_start(config: *const u8, len: usize) -> i64 {
    let raw = slice_from(config, len);
    let parsed: EngineConfig = match serde_json::from_slice(raw) {
        Ok(parsed) => parsed,
        Err(_) => return -1,
    };
    match Engine::new(parsed) {
        Ok(engine) => {
            let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
            engines()
                .lock()
                .expect("engine registry poisoned")
                .insert(handle, engine);
            handle
        }
        Err(_) => -1,
    }
}

/// Stop an engine and release its resources.
#[no_mangle]
pub extern "C" fn wh_engine_stop(handle: i64) {
    let engine = {
        let mut map = engines().lock().expect("engine registry poisoned");
        map.remove(&handle)
    };
    if let Some(engine) = engine {
        engine.shutdown();
    }
}

/// Drive the engine manually (used by the single threaded browser build).
#[no_mangle]
pub extern "C" fn wh_tick(handle: i64) -> i32 {
    match engine_of(handle) {
        Ok(engine) => {
            if engine.tick() {
                1
            } else {
                0
            }
        }
        Err(_) => -1,
    }
}

/// Search the index.  Returns a JSON array of hits.
///
/// # Safety
///
/// The pointer has to point to `len` readable bytes that stay valid for
/// the duration of the call, and the pointer `out_len` has to point to a
/// writable `usize` that stays valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wh_search(
    handle: i64,
    query: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let engine = match engine_of(handle) {
        Ok(engine) => engine,
        Err(error) => return return_error(&error, out_len),
    };
    let raw = slice_from(query, len);
    let query = String::from_utf8_lossy(raw).to_string();
    match engine.search(&query) {
        Ok(hits) => return_json(&hits, out_len),
        Err(error) => return_error(&error, out_len),
    }
}

/// Add a torrent by magnet link.  Returns the torrent status as JSON.
///
/// # Safety
///
/// The pointer has to point to `len` readable bytes that stay valid for
/// the duration of the call, and the pointer `out_len` has to point to a
/// writable `usize` that stays valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wh_add_torrent(
    handle: i64,
    magnet: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let engine = match engine_of(handle) {
        Ok(engine) => engine,
        Err(error) => return return_error(&error, out_len),
    };
    let raw = slice_from(magnet, len);
    let magnet = String::from_utf8_lossy(raw).to_string();
    match engine.add_torrent(&magnet) {
        Ok(status) => return_json(&status, out_len),
        Err(error) => return_error(&error, out_len),
    }
}

/// List the known torrents as JSON.
///
/// # Safety
///
/// The pointer `out_len` has to point to a writable `usize` that stays
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wh_list_torrents(handle: i64, out_len: *mut usize) -> *mut u8 {
    match engine_of(handle) {
        Ok(engine) => return_json(&engine.list_torrents(), out_len),
        Err(error) => return_error(&error, out_len),
    }
}

/// Diagnostics of the running engine as JSON.
///
/// # Safety
///
/// The pointer `out_len` has to point to a writable `usize` that stays
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wh_diagnostics(handle: i64, out_len: *mut usize) -> *mut u8 {
    match engine_of(handle) {
        Ok(engine) => return_json(&engine.diagnostics(), out_len),
        Err(error) => return_error(&error, out_len),
    }
}

/// Pause a transfer.
///
/// # Safety
///
/// The pointer has to point to `len` readable bytes that stay valid for
/// the duration of the call, and the pointer `out_len` has to point to a
/// writable `usize` that stays valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wh_pause(
    handle: i64,
    id: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let engine = match engine_of(handle) {
        Ok(engine) => engine,
        Err(error) => return return_error(&error, out_len),
    };
    let raw = slice_from(id, len);
    let id = String::from_utf8_lossy(raw).to_string();
    match engine.pause(&id) {
        Ok(status) => return_json(&status, out_len),
        Err(error) => return_error(&error, out_len),
    }
}

/// Resume a transfer.
///
/// # Safety
///
/// The pointer has to point to `len` readable bytes that stay valid for
/// the duration of the call, and the pointer `out_len` has to point to a
/// writable `usize` that stays valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wh_resume(
    handle: i64,
    id: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let engine = match engine_of(handle) {
        Ok(engine) => engine,
        Err(error) => return return_error(&error, out_len),
    };
    let raw = slice_from(id, len);
    let id = String::from_utf8_lossy(raw).to_string();
    match engine.resume(&id) {
        Ok(status) => return_json(&status, out_len),
        Err(error) => return_error(&error, out_len),
    }
}

/// Cancel a transfer and wipe its blinded data.
///
/// # Safety
///
/// The pointer has to point to `len` readable bytes that stay valid for
/// the duration of the call, and the pointer `out_len` has to point to a
/// writable `usize` that stays valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wh_cancel(
    handle: i64,
    id: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let engine = match engine_of(handle) {
        Ok(engine) => engine,
        Err(error) => return return_error(&error, out_len),
    };
    let raw = slice_from(id, len);
    let id = String::from_utf8_lossy(raw).to_string();
    match engine.cancel(&id) {
        Ok(status) => return_json(&status, out_len),
        Err(error) => return_error(&error, out_len),
    }
}

/// Run the adversarial self test and return the report as JSON.
///
/// # Safety
///
/// The pointer `out_len` has to point to a writable `usize` that stays
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wh_selftest(out_len: *mut usize) -> *mut u8 {
    let report = crate::sim::run_self_test();
    return_json(&report, out_len)
}

/// Version information of the core.
///
/// # Safety
///
/// The pointer `out_len` has to point to a writable `usize` that stays
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn wh_version(out_len: *mut usize) -> *mut u8 {
    let payload = serde_json::json!({
        "name": "whorrent-core",
        "version": env!("CARGO_PKG_VERSION"),
        "layers": [
            "zero-knowledge discovery (split PIR)",
            "embedded private transport (safety + private routes)",
            "plausible deniability storage (XOR blinding)",
            "adaptive mid latency mode (frame padding + jitter)"
        ],
    });
    return_json(&payload, out_len)
}

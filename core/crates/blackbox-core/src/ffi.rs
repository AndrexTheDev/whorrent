//! Stable C ABI of the core.
//!
//! The same functions are used by the Android JNI bridge, by the command line
//! tool and by the browser based QA console (the crate is compiled to
//! `wasm32-unknown-unknown`, so the bindings avoid any runtime specific
//! dependency).
//!
//! Every function that returns text returns a pointer to a heap buffer and
//! writes the length into `out_len`.  The caller releases the buffer with
//! [`bb_free`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use zeroize::Zeroizing;

use crate::engine::{Engine, EngineConfig};
use crate::error::{Error, Result};

static ENGINES: OnceLock<Mutex<HashMap<i64, Arc<Engine>>>> = OnceLock::new();
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn engines() -> &'static Mutex<HashMap<i64, Arc<Engine>>> {
    ENGINES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Allocate a buffer of `len` bytes that can be passed back to [`bb_free`].
#[no_mangle]
pub extern "C" fn bb_alloc(len: usize) -> *mut u8 {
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
/// [`bb_alloc`] or by one of the functions that return a buffer, and the
/// length has to be the length of that buffer.  A buffer that is released
/// twice, or a pointer that does not belong to this library, is undefined
/// behaviour.
#[no_mangle]
pub unsafe extern "C" fn bb_free(pointer: *mut u8, len: usize) {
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

/// Read a content id from its hexadecimal spelling.
///
/// The spelling is what a publication answered with and what a caller
/// stores: a content id of the wrong length is refused before anything is
/// withdrawn, so a typo cannot take another publication back.
fn parse_content_id(text: &str) -> Result<[u8; crate::torrent::CONTENT_ID_LEN]> {
    let bytes = hex::decode(text.trim()).map_err(|error| {
        Error::InvalidArgument(format!("the content id is not hexadecimal text: {error}"))
    })?;
    if bytes.len() != crate::torrent::CONTENT_ID_LEN {
        return Err(Error::InvalidArgument(format!(
            "a content id carries {} bytes, it has to carry {}",
            bytes.len(),
            crate::torrent::CONTENT_ID_LEN
        )));
    }
    let mut content_id = [0u8; crate::torrent::CONTENT_ID_LEN];
    content_id.copy_from_slice(&bytes);
    Ok(content_id)
}

fn engine_of(handle: i64) -> Result<Arc<Engine>> {
    let map = engines()
        .lock()
        .map_err(|_| Error::Invariant("the engine registry was poisoned by an earlier panic".into()))?;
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
pub unsafe extern "C" fn bb_engine_start(config: *const u8, len: usize) -> i64 {
    let raw = slice_from(config, len);
    let parsed: EngineConfig = match serde_json::from_slice(raw) {
        Ok(parsed) => parsed,
        Err(_) => return -1,
    };
    // The body of the call is guarded: a panic that reaches the boundary
    // of a foreign function aborts the process of the caller.  A start
    // that fails is reported as `-1`, like every other failure.
    let outcome = crate::guard::guard(|| -> Result<i64> {
        let engine = Engine::new(parsed)?;
        let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        let mut map = engines()
            .lock()
            .map_err(|_| Error::Invariant("the engine registry was poisoned".into()))?;
        map.insert(handle, engine);
        Ok(handle)
    });
    match outcome {
        Ok(handle) => handle,
        // The reason of the refusal is kept: the caller can ask for it
        // with [`bb_last_start_failure`].
        Err(error) => {
            crate::engine::remember_start_failure(&error);
            -1
        }
    }
}

/// The reason of the last start that failed.
///
/// The document is `{"ok":true,"failure":"the reason"}` while the last
/// start failed, and `{"ok":true,"failure":null}` when it worked.
///
/// The reason is the one of the last refused start, not the one of a
/// particular start: a caller that starts engines from several threads
/// asks for the reason of its own refusal with
/// [`bb_engine_start_reasoned`].
///
/// # Safety
///
/// The pointer `out_len` has to point to a writable `usize` that stays
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn bb_last_start_failure(out_len: *mut usize) -> *mut u8 {
    let payload = serde_json::json!({ "ok": true, "failure": crate::engine::last_start_failure() });
    return_json(&payload, out_len)
}

/// Start an engine and carry the reason of a refusal with the refusal.
///
/// The document is `{"ok":true,"handle":N}` when the engine started, and
/// `{"ok":false,"code":"...","message":"..."}` when it did not.  The
/// handle is written into `out_handle` as well: it is `-1` when the
/// engine was refused.
///
/// The reason travels with the refusal: a caller that starts engines
/// from several threads gets the reason of its own refusal and not the
/// reason of a refusal that happened in between.
///
/// # Safety
///
/// The pointer has to point to `len` readable bytes that stay valid for
/// the duration of the call, and the pointers `out_handle` and `out_len`
/// have to point to writable values that stay valid for the duration of
/// the call.
#[no_mangle]
pub unsafe extern "C" fn bb_engine_start_reasoned(
    config: *const u8,
    len: usize,
    out_handle: *mut i64,
    out_len: *mut usize,
) -> *mut u8 {
    let raw = slice_from(config, len);
    let parsed: EngineConfig = match serde_json::from_slice(raw) {
        Ok(parsed) => parsed,
        Err(_) => {
            let error = Error::InvalidArgument("the configuration is not a document".into());
            let payload = serde_json::json!({
                "ok": false,
                "code": error.code(),
                "message": error.to_string(),
            });
            if !out_handle.is_null() {
                *out_handle = -1;
            }
            return return_json(&payload, out_len);
        }
    };
    // The body of the call is guarded: a panic that reaches the boundary
    // of a foreign function aborts the process of the caller.
    let outcome = crate::guard::guard(|| -> Result<i64> {
        let engine = Engine::new(parsed)?;
        let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
        let mut map = engines()
            .lock()
            .map_err(|_| Error::Invariant("the engine registry was poisoned".into()))?;
        map.insert(handle, engine);
        Ok(handle)
    });
    // The match is the last expression of the function: the arms return
    // the buffer, and the return of the caller is the buffer itself.
    match outcome {
        Ok(handle) => {
            let payload = serde_json::json!({ "ok": true, "handle": handle });
            if !out_handle.is_null() {
                *out_handle = handle;
            }
            return_json(&payload, out_len)
        }
        Err(error) => {
            // The reason is kept for the callers that ask for it later,
            // and it is handed to this caller right away.
            crate::engine::remember_start_failure(&error);
            let payload = serde_json::json!({
                "ok": false,
                "code": error.code(),
                "message": error.to_string(),
            });
            if !out_handle.is_null() {
                *out_handle = -1;
            }
            return_json(&payload, out_len)
        }
    }
}

/// Stop an engine and release its resources.
#[no_mangle]
pub extern "C" fn bb_engine_stop(handle: i64) {
    // The stop is guarded as well: a panic inside the shutdown of the
    // engine must not abort the process of the caller.
    let _ = crate::guard::guard(|| -> Result<()> {
        let engine = {
            let mut map = engines()
                .lock()
                .map_err(|_| Error::Invariant("the engine registry was poisoned".into()))?;
            map.remove(&handle)
        };
        if let Some(engine) = engine {
            engine.shutdown();
        }
        Ok(())
    });
}

/// Drive the engine manually (used by the single threaded browser build).
#[no_mangle]
pub extern "C" fn bb_tick(handle: i64) -> i32 {
    let outcome = crate::guard::guard(|| -> Result<bool> {
        let engine = engine_of(handle)?;
        Ok(engine.tick())
    });
    match outcome {
        Ok(progressed) => i32::from(progressed),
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
pub unsafe extern "C" fn bb_search(
    handle: i64,
    query: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let raw = slice_from(query, len);
    let query = String::from_utf8_lossy(raw).to_string();
    let outcome = crate::guard::guard(|| -> Result<Vec<crate::discovery::SearchHit>> {
        let engine = engine_of(handle)?;
        engine.search(&query)
    });
    match outcome {
        Ok(hits) => {
            let payload = serde_json::json!({ "ok": true, "hits": hits });
            return_json(&payload, out_len)
        }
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
pub unsafe extern "C" fn bb_add_torrent(
    handle: i64,
    magnet: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let raw = slice_from(magnet, len);
    let magnet = String::from_utf8_lossy(raw).to_string();
    let outcome = crate::guard::guard(|| -> Result<crate::engine::TorrentStatus> {
        let engine = engine_of(handle)?;
        engine.add_torrent(&magnet)
    });
    match outcome {
        Ok(status) => {
            let payload = serde_json::json!({ "ok": true, "torrent": status });
            return_json(&payload, out_len)
        }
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
pub unsafe extern "C" fn bb_list_torrents(handle: i64, out_len: *mut usize) -> *mut u8 {
    let outcome = crate::guard::guard(|| -> Result<Vec<crate::engine::TorrentStatus>> {
        let engine = engine_of(handle)?;
        Ok(engine.list_torrents())
    });
    match outcome {
        Ok(torrents) => {
            let payload = serde_json::json!({ "ok": true, "torrents": torrents });
            return_json(&payload, out_len)
        }
        Err(error) => return_error(&error, out_len),
    }
}

/// Publish a content of this node and serve it.
///
/// `data` is the payload, `name` is the title that is indexed, `keywords`
/// is a JSON array of additional words and `discoverable` decides whether
/// the secret travels with the descriptor.
///
/// The document of a successful call is `{"ok":true,"publication":{...}}`
/// with the magnet link, the content id, the identifier of the plan, the
/// size, the number of the chunks and the keywords that were indexed.
///
/// The payload is handed over as the bytes of the call: a caller that
/// publishes a file reads it and passes the buffer.  Nothing of the
/// payload is copied into the answer, and the core keeps its own copy in
/// the store of the served contents.
///
/// # Safety
///
/// The pointers have to point to `len` readable bytes that stay valid for
/// the duration of the call, the pointer `out_len` has to point to a
/// writable `usize` that stays valid for the duration of the call, and
/// the name and the keywords have to be UTF-8.
#[no_mangle]
pub unsafe extern "C" fn bb_publish(
    handle: i64,
    data: *const u8,
    data_len: usize,
    name: *const u8,
    name_len: usize,
    keywords: *const u8,
    keywords_len: usize,
    discoverable: i32,
    out_len: *mut usize,
) -> *mut u8 {
    // The copy of the payload that this call makes is guarded: it is wiped
    // when the publication is done, whether it succeeded or not, and the copy
    // that the store of the served contents keeps is wiped when the content is
    // withdrawn or the engine is dropped (roadmap item 1.5).
    let payload = Zeroizing::new(slice_from(data, data_len).to_vec());
    let name = String::from_utf8_lossy(slice_from(name, name_len)).to_string();
    // The keywords are a JSON array: a caller that sends something else
    // is told so instead of having its words guessed.
    let keywords: Vec<String> = if keywords_len == 0 {
        Vec::new()
    } else {
        match serde_json::from_slice::<Vec<String>>(slice_from(keywords, keywords_len)) {
            Ok(list) => list,
            Err(error) => {
                let error = Error::InvalidArgument(format!(
                    "the keywords are not a JSON array of strings: {error}"
                ));
                return return_error(&error, out_len);
            }
        }
    };
    let outcome = crate::guard::guard(|| -> Result<crate::engine::PublishOutcome> {
        let engine = engine_of(handle)?;
        engine.publish(&name, payload.to_vec(), &keywords, discoverable != 0)
    });
    match outcome {
        Ok(publication) => {
            let payload = serde_json::json!({ "ok": true, "publication": publication });
            return_json(&payload, out_len)
        }
        Err(error) => return_error(&error, out_len),
    }
}

/// Withdraw a content that this node published.
///
/// The content id is the hexadecimal spelling that `bb_publish` answered
/// with.  The document is `{"ok":true,"withdrawn":true}`; a content that was
/// withdrawn already answers `{"ok":true,"withdrawn":false}`, because the
/// publication is gone either way.
///
/// A withdrawal is the withdrawal of *this directory*: it does not reach a
/// client that already downloaded the bytes, and it does not revoke the
/// magnet link — a client that resolves the link afterwards is told that the
/// content was withdrawn.  README item 23 states the rest.
///
/// # Safety
///
/// The pointer has to point to `content_id_len` readable bytes that stay
/// valid for the duration of the call, and the pointer `out_len` has to
/// point to a writable `usize` that stays valid for the duration of the call.
/// The content id has to be UTF-8.
#[no_mangle]
pub unsafe extern "C" fn bb_withdraw(
    handle: i64,
    content_id: *const u8,
    content_id_len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let text = String::from_utf8_lossy(slice_from(content_id, content_id_len)).to_string();
    let outcome = crate::guard::guard(|| -> Result<bool> {
        let content_id = parse_content_id(&text)?;
        let engine = engine_of(handle)?;
        engine.withdraw(content_id)
    });
    match outcome {
        Ok(withdrawn) => {
            let payload = serde_json::json!({ "ok": true, "withdrawn": withdrawn });
            return_json(&payload, out_len)
        }
        Err(error) => return_error(&error, out_len),
    }
}

/// The contents that this node serves.
///
/// The document is `{"ok":true,"served":[...]}`.  A node that serves
/// nothing answers with an empty list and not with a failure.
///
/// # Safety
///
/// The pointer `out_len` has to point to a writable `usize` that stays
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn bb_served(handle: i64, out_len: *mut usize) -> *mut u8 {
    let outcome = crate::guard::guard(|| -> Result<Vec<crate::engine::ServedSummary>> {
        let engine = engine_of(handle)?;
        Ok(engine.served())
    });
    match outcome {
        Ok(served) => {
            // The content id is spelled the way `bb_publish` spelled it, so
            // that a caller takes a publication back with the id it already
            // has: a list of bytes would need the caller to spell it itself,
            // and one wrong spelling would withdraw nothing.
            let served: Vec<serde_json::Value> = served
                .into_iter()
                .map(|content| {
                    serde_json::json!({
                        "magnet_uri": content.magnet_uri,
                        "name": content.name,
                        "content_id": hex::encode(content.content_id),
                        "size": content.size,
                        "chunk_count": content.chunk_count,
                        "discoverable": content.discoverable,
                    })
                })
                .collect();
            let payload = serde_json::json!({ "ok": true, "served": served });
            return_json(&payload, out_len)
        }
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
pub unsafe extern "C" fn bb_diagnostics(handle: i64, out_len: *mut usize) -> *mut u8 {
    let outcome = crate::guard::guard(|| -> Result<crate::engine::Diagnostics> {
        let engine = engine_of(handle)?;
        Ok(engine.diagnostics())
    });
    match outcome {
        Ok(diagnostics) => {
            let payload = serde_json::json!({ "ok": true, "diagnostics": diagnostics });
            return_json(&payload, out_len)
        }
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
pub unsafe extern "C" fn bb_pause(
    handle: i64,
    id: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let raw = slice_from(id, len);
    let id = String::from_utf8_lossy(raw).to_string();
    let outcome = crate::guard::guard(|| -> Result<crate::engine::TorrentStatus> {
        let engine = engine_of(handle)?;
        engine.pause(&id)
    });
    match outcome {
        Ok(status) => {
            let payload = serde_json::json!({ "ok": true, "torrent": status });
            return_json(&payload, out_len)
        }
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
pub unsafe extern "C" fn bb_resume(
    handle: i64,
    id: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let raw = slice_from(id, len);
    let id = String::from_utf8_lossy(raw).to_string();
    let outcome = crate::guard::guard(|| -> Result<crate::engine::TorrentStatus> {
        let engine = engine_of(handle)?;
        engine.resume(&id)
    });
    match outcome {
        Ok(status) => {
            let payload = serde_json::json!({ "ok": true, "torrent": status });
            return_json(&payload, out_len)
        }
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
pub unsafe extern "C" fn bb_cancel(
    handle: i64,
    id: *const u8,
    len: usize,
    out_len: *mut usize,
) -> *mut u8 {
    let raw = slice_from(id, len);
    let id = String::from_utf8_lossy(raw).to_string();
    let outcome = crate::guard::guard(|| -> Result<crate::engine::TorrentStatus> {
        let engine = engine_of(handle)?;
        engine.cancel(&id)
    });
    match outcome {
        Ok(status) => {
            let payload = serde_json::json!({ "ok": true, "torrent": status });
            return_json(&payload, out_len)
        }
        Err(error) => return_error(&error, out_len),
    }
}

/// Remove every blinded file of the engine and forget its transfers.
///
/// The answer carries the number of the forgotten transfers.
///
/// # Safety
///
/// The pointer `out_len` has to point to a writable `usize` that stays
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn bb_wipe(handle: i64, out_len: *mut usize) -> *mut u8 {
    let outcome = crate::guard::guard(|| -> Result<usize> {
        let engine = engine_of(handle)?;
        engine.wipe_store()
    });
    match outcome {
        Ok(forgotten) => {
            let payload = serde_json::json!({ "ok": true, "forgotten": forgotten });
            return_json(&payload, out_len)
        }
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
pub unsafe extern "C" fn bb_selftest(out_len: *mut usize) -> *mut u8 {
    let outcome = crate::guard::guard(|| -> Result<crate::sim::SelfTestReport> {
        Ok(crate::sim::run_self_test())
    });
    match outcome {
        Ok(report) => {
            let payload = serde_json::json!({ "ok": true, "report": report });
            return_json(&payload, out_len)
        }
        Err(error) => return_error(&error, out_len),
    }
}

/// Version information of the core.
///
/// # Safety
///
/// The pointer `out_len` has to point to a writable `usize` that stays
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn bb_version(out_len: *mut usize) -> *mut u8 {
    let payload = serde_json::json!({
        "ok": true,
        "name": "blackbox-core",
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Read the answer of a call and release the buffer.
    unsafe fn read(pointer: *mut u8, len: usize) -> String {
        let text = String::from_utf8_lossy(std::slice::from_raw_parts(pointer, len)).to_string();
        bb_free(pointer, len);
        text
    }

    /// Run a call that returns a document and parse it.
    unsafe fn call(body: impl FnOnce(&mut usize) -> *mut u8) -> serde_json::Value {
        let mut len = 0usize;
        let pointer = body(&mut len);
        let text = read(pointer, len);
        serde_json::from_str(&text).expect("the answer has to be a JSON document")
    }

    #[test]
    fn a_call_with_an_unknown_handle_is_an_error() {
        // The answer of a call that cannot be carried out says so: the
        // caller does not have to guess what happened.
        unsafe {
            let answer = call(|len| bb_list_torrents(4711, len));
            assert_eq!(answer["ok"], serde_json::json!(false));
            assert_eq!(answer["code"], serde_json::json!("not_found"));

            let answer = call(|len| bb_search(4711, b"ubuntu".as_ptr(), 6, len));
            assert_eq!(answer["ok"], serde_json::json!(false));

            let answer = call(|len| bb_wipe(4711, len));
            assert_eq!(answer["ok"], serde_json::json!(false));

            // Every answer is a document that says whether it worked: a
            // caller never has to guess whether an empty answer is an empty
            // result or a failure.
            let answer = call(|len| bb_diagnostics(4711, len));
            assert_eq!(answer["ok"], serde_json::json!(false));
            assert!(answer["message"].as_str().unwrap().contains("not found"));
        }
    }

    #[test]
    fn a_start_that_is_refused_names_its_reason() {
        // A start answers with `-1` and nothing else, but the caller needs
        // to know why the engine did not start: a configuration that the
        // core refuses has to be named, otherwise the user does not know
        // what to change.
        let directory = std::env::temp_dir().join("blackbox-ffi-refused");
        let _ = std::fs::remove_dir_all(&directory);
        let config = serde_json::json!({
            "data_dir": directory.to_string_lossy(),
            "privacy": "balanced",
            "frame_size": 10240,
            "jitter_rate": 6.0,
            "discovery_mode": "split_pir",
            // The split PIR needs two independent operators.
            "index_shards": 1,
            "seed": 42,
            "overlay": true,
            "overlay_nodes": 8,
            "background_threads": false,
        });
        let raw = serde_json::to_vec(&config).unwrap();
        let handle = unsafe { bb_engine_start(raw.as_ptr(), raw.len()) };
        assert_eq!(handle, -1, "the engine must not start");
        let answer = unsafe { call(|len| bb_last_start_failure(len)) };
        assert_eq!(answer["ok"], serde_json::json!(true));
        let reason = answer["failure"]
            .as_str()
            .expect("the refusal has a reason")
            .to_string();
        assert!(
            reason.contains("shards"),
            "the reason has to name the setting: {reason}"
        );

        // The reason of the last refusal stays: a start that works says
        // nothing about a refusal that is over, and a client that asks
        // for the reason of its own refusal always gets one.
        let config = serde_json::json!({
            "data_dir": directory.to_string_lossy(),
            "privacy": "balanced",
            "frame_size": 10240,
            "jitter_rate": 6.0,
            "discovery_mode": "split_pir",
            "index_shards": 2,
            "seed": 42,
            "overlay": true,
            "overlay_nodes": 8,
            "background_threads": false,
        });
        let raw = serde_json::to_vec(&config).unwrap();
        let handle = unsafe { bb_engine_start(raw.as_ptr(), raw.len()) };
        assert!(handle > 0, "the engine has to start");
        bb_engine_stop(handle);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_refusal_carries_its_own_reason() {
        // The reason of a refusal travels with the refusal: a caller that
        // starts engines from several threads gets the reason of its own
        // refusal and not the reason of a refusal that happened in
        // between.
        let directory = std::env::temp_dir().join("blackbox-ffi-reasoned");
        let _ = std::fs::remove_dir_all(&directory);
        let config = serde_json::json!({
            "data_dir": directory.to_string_lossy(),
            "privacy": "balanced",
            "frame_size": 10240,
            "jitter_rate": 6.0,
            "discovery_mode": "split_pir",
            // The split PIR needs two independent operators.
            "index_shards": 1,
            "seed": 42,
            "overlay": true,
            "overlay_nodes": 8,
            "background_threads": false,
        });
        let raw = serde_json::to_vec(&config).unwrap();
        let mut len = 0usize;
        let mut handle: i64 = 0;
        let pointer = unsafe {
            bb_engine_start_reasoned(raw.as_ptr(), raw.len(), &mut handle, &mut len)
        };
        assert_eq!(handle, -1, "the engine must not start");
        let answer = unsafe { read(pointer, len) };
        let answer: serde_json::Value =
            serde_json::from_str(&answer).expect("the answer has to be a JSON document");
        assert_eq!(answer["ok"], serde_json::json!(false));
        let reason = answer["message"]
            .as_str()
            .expect("the refusal has a reason")
            .to_string();
        assert!(
            reason.contains("shards"),
            "the reason has to name the setting: {reason}"
        );

        // A start that works answers with the handle, and the reason of
        // the refusal before it is still the one of that refusal.
        let config = serde_json::json!({
            "data_dir": directory.to_string_lossy(),
            "privacy": "balanced",
            "frame_size": 10240,
            "jitter_rate": 6.0,
            "discovery_mode": "split_pir",
            "index_shards": 2,
            "seed": 42,
            "overlay": true,
            "overlay_nodes": 8,
            "background_threads": false,
        });
        let raw = serde_json::to_vec(&config).unwrap();
        let mut len = 0usize;
        let mut handle: i64 = 0;
        let pointer = unsafe {
            bb_engine_start_reasoned(raw.as_ptr(), raw.len(), &mut handle, &mut len)
        };
        assert!(handle > 0, "the engine has to start");
        let answer = unsafe { read(pointer, len) };
        let answer: serde_json::Value =
            serde_json::from_str(&answer).expect("the answer has to be a JSON document");
        assert_eq!(answer["ok"], serde_json::json!(true));
        assert_eq!(answer["handle"], serde_json::json!(handle));
        bb_engine_stop(handle);

        // The reason of the refusal is still the one of the last refusal.
        let answer = unsafe { call(|len| bb_last_start_failure(len)) };
        assert!(answer["failure"].as_str().unwrap().contains("shards"));
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn an_engine_answers_over_the_boundary() {
        // The whole path of the interface is walked: start, list, wipe and
        // stop.  Every answer has to be a document that the caller can
        // read.
        let directory = std::env::temp_dir().join("blackbox-ffi-boundary");
        let _ = std::fs::remove_dir_all(&directory);
        let config = serde_json::json!({
            "data_dir": directory.to_string_lossy(),
            "privacy": "balanced",
            "frame_size": 10240,
            "jitter_rate": 6.0,
            "discovery_mode": "split_pir",
            "index_shards": 2,
            "seed": 42,
            "overlay": true,
            "overlay_nodes": 8,
            "background_threads": false,
        });
        let raw = serde_json::to_vec(&config).unwrap();
        let handle = unsafe { bb_engine_start(raw.as_ptr(), raw.len()) };
        assert!(handle > 0, "the engine has to start");

        unsafe {
            let answer = call(|len| bb_list_torrents(handle, len));
            assert_eq!(answer["ok"], serde_json::json!(true));
            assert_eq!(answer["torrents"].as_array().unwrap().len(), 0);

            let answer = call(|len| bb_search(handle, b"ubuntu".as_ptr(), 6, len));
            assert_eq!(answer["ok"], serde_json::json!(true));
            assert_eq!(answer["hits"].as_array().unwrap().len(), 1);

            let answer = call(|len| bb_wipe(handle, len));
            assert_eq!(answer["ok"], serde_json::json!(true));
            assert_eq!(answer["forgotten"], serde_json::json!(0));

            let answer = call(|len| bb_version(len));
            assert_eq!(answer["ok"], serde_json::json!(true));
            assert_eq!(answer["name"], serde_json::json!("blackbox-core"));

            // The diagnostics name the level of the cover traffic that the
            // client runs with, and the level that the engine recommends:
            // a surface reads both from here and does not carry a constant
            // of its own, which a release would make stale.
            let answer = call(|len| bb_diagnostics(handle, len));
            assert_eq!(answer["ok"], serde_json::json!(true), "{answer}");
            assert_eq!(answer["diagnostics"]["cover_frames"], serde_json::json!(0));
            assert_eq!(
                answer["diagnostics"]["recommended_cover_frames"],
                serde_json::json!(crate::engine::RECOMMENDED_COVER_FRAMES)
            );
        }
        bb_engine_stop(handle);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_publication_over_the_c_abi_answers_with_its_link() {
        // The publishing path is part of the C ABI: a consumer that does
        // not use the Rust API has to be able to publish and to ask what
        // the node serves, and the two calls have to agree with the
        // engine.  The payload is a block of the store plus a half, so
        // that the plan of the publication has two chunks.
        let directory = std::env::temp_dir().join("blackbox-ffi-publish");
        let _ = std::fs::remove_dir_all(&directory);
        let config = serde_json::json!({
            "data_dir": directory.to_string_lossy(),
            "privacy": "balanced",
            "frame_size": 10240,
            "jitter_rate": 6.0,
            "discovery_mode": "split_pir",
            "index_shards": 2,
            "seed": 43,
            "overlay": true,
            "overlay_nodes": 8,
            "background_threads": false,
        });
        let raw = serde_json::to_vec(&config).unwrap();
        let handle = unsafe { bb_engine_start(raw.as_ptr(), raw.len()) };
        assert!(handle > 0, "the engine has to start");

        let block = crate::storage::POOL_BLOCK_SIZE;
        let payload: Vec<u8> = (0..block + block / 2).map(|i| (i % 251) as u8).collect();
        let name = "a documentary of the publisher";
        let keywords = serde_json::to_vec(&["documentary".to_string()]).unwrap();
        unsafe {
            let answer = call(|len| {
                bb_publish(
                    handle,
                    payload.as_ptr(),
                    payload.len(),
                    name.as_ptr(),
                    name.len(),
                    keywords.as_ptr(),
                    keywords.len(),
                    0,
                    len,
                )
            });
            assert_eq!(answer["ok"], serde_json::json!(true), "{answer}");
            let publication = &answer["publication"];
            let link = publication["magnet_uri"]
                .as_str()
                .expect("the publication carries its link");
            assert!(
                link.starts_with(&crate::torrent::magnet_scheme()),
                "the link opens with the scheme of the overlay: {link}"
            );
            assert_eq!(publication["size"], serde_json::json!(payload.len()));
            assert_eq!(publication["chunk_count"], serde_json::json!(2));
            assert!(
                !publication["keywords"]
                    .as_array()
                    .unwrap()
                    .is_empty(),
                "the words of the title are indexed"
            );

            // What the node serves is what the call published, and the
            // link of the list is the link of the answer.
            let answer = call(|len| bb_served(handle, len));
            assert_eq!(answer["ok"], serde_json::json!(true));
            let served = answer["served"].as_array().unwrap();
            assert!(
                served
                    .iter()
                    .any(|content| content["magnet_uri"] == serde_json::json!(link)),
                "the published content is served: {served:?}"
            );

            // A publication without bytes is refused with a reason: the
            // caller does not have to guess what went wrong.
            let answer = call(|len| {
                bb_publish(
                    handle,
                    b"".as_ptr(),
                    0,
                    name.as_ptr(),
                    name.len(),
                    std::ptr::null(),
                    0,
                    0,
                    len,
                )
            });
            assert_eq!(answer["ok"], serde_json::json!(false));
            assert!(answer["message"].as_str().unwrap().contains("without bytes"));

            // Keywords that are not an array of strings are named as such.
            let answer = call(|len| {
                bb_publish(
                    handle,
                    payload.as_ptr(),
                    payload.len(),
                    name.as_ptr(),
                    name.len(),
                    b"not json".as_ptr(),
                    8,
                    0,
                    len,
                )
            });
            assert_eq!(answer["ok"], serde_json::json!(false));
            assert!(answer["message"]
                .as_str()
                .unwrap()
                .contains("JSON array of strings"));
        }
        bb_engine_stop(handle);
        let _ = std::fs::remove_dir_all(&directory);
    }
}

//! JNI bridge of the BlackBox core.
//!
//! The Android client talks to the Rust core through the small, stable
//! surface below.  Every call returns a JSON string, which keeps the Kotlin
//! side free of parsing rules and makes the bridge easy to audit.
//!
//! The Kotlin counterpart is `org.blackbox.core.BlackBoxNative`.

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jlong, jstring};
use jni::JNIEnv;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

fn to_java_string(env: &mut JNIEnv, value: &str) -> jstring {
    match env.new_string(value) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// The answer of a call that could not be carried out.
///
/// Every failure of the bridge carries a machine readable code and a
/// reason, the same way the C ABI of the core does.  A caller never has
/// to guess what went wrong.
fn failure(env: &mut JNIEnv, code: &str, message: &str) -> jstring {
    let payload = serde_json::json!({
        "ok": false,
        "code": code,
        "message": message,
    });
    to_java_string(env, &payload.to_string())
}

/// Run the body of a JNI call and turn a panic into an answer.
///
/// A panic that reaches the boundary of a foreign function aborts the
/// process of the application: the client would die without a reason and
/// without a chance to save the state of the user.  The guard turns such
/// a panic into an ordinary error answer, which the client shows like
/// every other failure.
fn guarded(env: &mut JNIEnv, body: impl FnOnce(&mut JNIEnv) -> jstring) -> jstring {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&mut *env)));
    match outcome {
        Ok(answer) => answer,
        Err(_) => failure(&mut *env, "invariant", "the core stopped unexpectedly"),
    }
}

/// Run the body of a JNI call that returns a handle.
fn guarded_handle(env: &mut JNIEnv, body: impl FnOnce(&mut JNIEnv) -> jlong) -> jlong {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&mut *env)));
    // A handle that is not a handle is the answer of a failure: the client
    // asks the library for the version and it does not find one.
    outcome.unwrap_or(-1)
}

/// Run the body of a JNI call that returns nothing.
fn guarded_unit(env: &mut JNIEnv, body: impl FnOnce(&mut JNIEnv)) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&mut *env)));
}

static ENGINES: OnceLock<Mutex<HashMap<jlong, Arc<blackbox_core::engine::Engine>>>> =
    OnceLock::new();
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn engines() -> &'static Mutex<HashMap<jlong, Arc<blackbox_core::engine::Engine>>> {
    ENGINES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Start an engine.  Returns the handle or `-1` on failure.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
) -> jlong {
    guarded_handle(&mut env, |env| {
        let config_json = match env.get_string(&config) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return -1,
        };
        let parsed: blackbox_core::engine::EngineConfig = match serde_json::from_str(&config_json) {
            Ok(parsed) => parsed,
            Err(_) => {
                // A configuration that cannot be read is a mistake of the
                // caller, and the reason is kept like every other refusal.
                blackbox_core::engine::remember_start_failure(
                    &blackbox_core::error::Error::InvalidArgument(
                        "the configuration is not a document".into(),
                    ),
                );
                return -1;
            }
        };
        match blackbox_core::engine::Engine::new(parsed) {
            Ok(engine) => {
                let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
                let mut map = match engines().lock() {
                    Ok(map) => map,
                    Err(_) => return -1,
                };
                map.insert(handle, engine);
                handle
            }
            // The reason of the refusal is kept by the core: the client
            // asks for it and shows it to the user.
            Err(_) => -1,
        }
    })
}

/// Start an engine and carry the reason of a refusal with the refusal.
///
/// The answer is a JSON document: `{"ok":true,"handle":N}` when the
/// engine started, and `{"ok":false,"code":"...","message":"..."}` when
/// it did not.  The reason belongs to this start: a client that starts
/// the engine from several threads gets the reason of its own refusal
/// and not the reason of a refusal that happened in between.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStartReasoned(
    mut env: JNIEnv,
    _class: JClass,
    config: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let config_json = match env.get_string(&config) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "the configuration is not a document"),
        };
        let parsed: blackbox_core::engine::EngineConfig = match serde_json::from_str(&config_json) {
            Ok(parsed) => parsed,
            Err(_) => return failure(env, "invalid_argument", "the configuration is not a document"),
        };
        match blackbox_core::engine::Engine::new(parsed) {
            Ok(engine) => {
                let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
                let mut map = match engines().lock() {
                    Ok(map) => map,
                    Err(_) => {
                        return failure(env, "invariant", "the engine registry was poisoned")
                    }
                };
                map.insert(handle, engine);
                let payload = serde_json::json!({ "ok": true, "handle": handle });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                // The reason travels with the refusal: the client does not
                // have to ask for the reason of the last refusal, which
                // could be the reason of another thread.
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// The reason of the last start that failed.
///
/// A start that fails answers with `-1`, and the reason of the refusal is
/// asked for here: the client shows it, otherwise the user does not know
/// what to change.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStartFailure(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    guarded(&mut env, |env| {
        let payload = serde_json::json!({
            "ok": true,
            "failure": blackbox_core::engine::last_start_failure(),
        });
        to_java_string(env, &payload.to_string())
    })
}

/// Stop an engine.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStop(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    guarded_unit(&mut env, |_env| {
        let engine = {
            let mut map = match engines().lock() {
                Ok(map) => map,
                // A registry that was poisoned cannot be trusted: the
                // engine is dropped together with the map.
                Err(_) => return,
            };
            map.remove(&handle)
        };
        if let Some(engine) = engine {
            engine.shutdown();
        }
    });
}

fn engine_of(handle: jlong) -> Option<Arc<blackbox_core::engine::Engine>> {
    if handle <= 0 {
        return None;
    }
    engines().lock().ok()?.get(&handle).cloned()
}

/// Search the index.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeSearch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    query: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let query = match env.get_string(&query) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "invalid query"),
        };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.search(&query) {
            Ok(hits) => {
                let payload = serde_json::json!({ "ok": true, "hits": hits });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// Add a torrent by magnet link.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeAddTorrent(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    magnet: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let magnet = match env.get_string(&magnet) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "invalid magnet"),
        };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.add_torrent(&magnet) {
            Ok(status) => {
                let payload = serde_json::json!({ "ok": true, "torrent": status });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// Start the standard mode of the engine.
///
/// The standard mode speaks the **public** protocol of BitTorrent: the
/// trackers and the peers of a swarm see the address of the client and
/// the content of the swarm is public to everybody who knows its
/// identifier.  The client shows the warning of the core next to the
/// mode; the warning is asked for with `nativeStandardWarning`.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStandardStart(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    config: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let config_json = match env.get_string(&config) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "invalid configuration"),
        };
        let parsed: blackbox_core::engine_standard::StandardConfig =
            match serde_json::from_str(&config_json) {
                Ok(parsed) => parsed,
                Err(_) => return failure(env, "invalid_argument", "invalid configuration"),
            };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.standard_start(parsed) {
            Ok(info) => {
                let payload = serde_json::json!({ "ok": true, "standard": info });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// Stop the standard mode of the engine.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStandardStop(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guarded(&mut env, |env| {
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        let payload = serde_json::json!({ "ok": true, "stopped": engine.standard_stop() });
        to_java_string(env, &payload.to_string())
    })
}

/// Add a torrent of the standard mode by magnet link.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStandardAdd(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    magnet: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let magnet = match env.get_string(&magnet) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "invalid magnet"),
        };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.standard_add_magnet(&magnet) {
            Ok(info_hash) => {
                let payload = serde_json::json!({ "ok": true, "info_hash": info_hash });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// Add a torrent of the standard mode by its document.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStandardAddFile(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    document: JByteArray,
) -> jstring {
    guarded(&mut env, |env| {
        let bytes = match env.convert_byte_array(&document) {
            Ok(bytes) => bytes,
            Err(_) => return failure(env, "invalid_argument", "invalid document"),
        };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.standard_add_metainfo(&bytes) {
            Ok(info_hash) => {
                let payload = serde_json::json!({ "ok": true, "info_hash": info_hash });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// List the torrents of the standard mode.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStandardList(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guarded(&mut env, |env| {
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        let payload = serde_json::json!({ "ok": true, "torrents": engine.standard_list() });
        to_java_string(env, &payload.to_string())
    })
}

/// Pause a torrent of the standard mode.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStandardPause(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    info_hash: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let info_hash = match env.get_string(&info_hash) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "invalid identifier"),
        };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.standard_pause(&info_hash) {
            Ok(()) => {
                let payload = serde_json::json!({ "ok": true });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// Resume a torrent of the standard mode.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStandardResume(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    info_hash: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let info_hash = match env.get_string(&info_hash) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "invalid identifier"),
        };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.standard_resume(&info_hash) {
            Ok(()) => {
                let payload = serde_json::json!({ "ok": true });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// Remove a torrent of the standard mode.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStandardRemove(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    info_hash: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let info_hash = match env.get_string(&info_hash) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "invalid identifier"),
        };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.standard_remove(&info_hash) {
            Ok(()) => {
                let payload = serde_json::json!({ "ok": true });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// The warning of the standard mode.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeStandardWarning(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    guarded(&mut env, |env| {
        let payload = serde_json::json!({
            "ok": true,
            "warning": blackbox_core::engine_standard::STANDARD_MODE_WARNING,
        });
        to_java_string(env, &payload.to_string())
    })
}

/// List the known torrents.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeListTorrents(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guarded(&mut env, |env| {
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        let payload = serde_json::json!({ "ok": true, "torrents": engine.list_torrents() });
        to_java_string(env, &payload.to_string())
    })
}

/// Diagnostics of the running engine.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeDiagnostics(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guarded(&mut env, |env| {
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        let payload = serde_json::json!({ "ok": true, "diagnostics": engine.diagnostics() });
        to_java_string(env, &payload.to_string())
    })
}

/// Run the adversarial self test.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeSelftest(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    guarded(&mut env, |env| {
        let report = blackbox_core::sim::run_self_test();
        let payload = serde_json::json!({ "ok": true, "report": report });
        to_java_string(env, &payload.to_string())
    })
}

/// Pause a transfer.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativePause(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    id: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let id = match env.get_string(&id) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "invalid id"),
        };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.pause(&id) {
            Ok(status) => {
                let payload = serde_json::json!({ "ok": true, "torrent": status });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// Resume a transfer.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeResume(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    id: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let id = match env.get_string(&id) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "invalid id"),
        };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.resume(&id) {
            Ok(status) => {
                let payload = serde_json::json!({ "ok": true, "torrent": status });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// Cancel a transfer and wipe the blinded data.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeCancel(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    id: JString,
) -> jstring {
    guarded(&mut env, |env| {
        let id = match env.get_string(&id) {
            Ok(value) => value.to_string_lossy().to_string(),
            Err(_) => return failure(env, "invalid_argument", "invalid id"),
        };
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.cancel(&id) {
            Ok(status) => {
                let payload = serde_json::json!({ "ok": true, "torrent": status });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// Remove every blinded file of the engine and forget its transfers.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeWipe(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    guarded(&mut env, |env| {
        let engine = match engine_of(handle) {
            Some(engine) => engine,
            None => return failure(env, "not_found", "invalid handle"),
        };
        match engine.wipe_store() {
            Ok(forgotten) => {
                let payload = serde_json::json!({ "ok": true, "forgotten": forgotten });
                to_java_string(env, &payload.to_string())
            }
            Err(error) => {
                let payload = serde_json::json!({
                    "ok": false,
                    "code": error.code(),
                    "message": error.to_string(),
                });
                to_java_string(env, &payload.to_string())
            }
        }
    })
}

/// Version information.
#[no_mangle]
pub extern "system" fn Java_org_blackbox_core_BlackBoxNative_nativeVersion(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    guarded(&mut env, |env| to_java_string(env, blackbox_core::VERSION))
}


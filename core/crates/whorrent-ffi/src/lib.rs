//! JNI bridge of the Whorrent core.
//!
//! The Android client talks to the Rust core through the small, stable
//! surface below.  Every call returns a JSON string, which keeps the Kotlin
//! side free of parsing rules and makes the bridge easy to audit.
//!
//! The Kotlin counterpart is `org.whorrent.core.WhorrentNative`.

use jni::objects::JClass;
use jni::sys::{jbyteArray, jlong, jstring, JNI_FALSE, JNI_TRUE};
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

static ENGINES: OnceLock<Mutex<HashMap<jlong, Arc<whorrent_core::engine::Engine>>>> =
    OnceLock::new();
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

fn engines() -> &'static Mutex<HashMap<jlong, Arc<whorrent_core::engine::Engine>>> {
    ENGINES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Start an engine.  Returns the handle or `-1` on failure.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    config: jstring,
) -> jlong {
    let config_json = match env.get_string(&config) {
        Ok(value) => value.to_string_lossy().to_string(),
        Err(_) => return -1,
    };
    let parsed: whorrent_core::engine::EngineConfig = match serde_json::from_str(&config_json) {
        Ok(parsed) => parsed,
        Err(_) => return -1,
    };
    match whorrent_core::engine::Engine::new(parsed) {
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

/// Stop an engine.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativeStop(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    let engine = engines()
        .lock()
        .expect("engine registry poisoned")
        .remove(&handle);
    if let Some(engine) = engine {
        engine.shutdown();
    }
}

fn engine_of(handle: jlong) -> Option<Arc<whorrent_core::engine::Engine>> {
    if handle <= 0 {
        return None;
    }
    engines()
        .lock()
        .expect("engine registry poisoned")
        .get(&handle)
        .cloned()
}

/// Search the index.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativeSearch(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    query: jstring,
) -> jstring {
    let query = match env.get_string(&query) {
        Ok(value) => value.to_string_lossy().to_string(),
        Err(_) => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid query\"}"),
    };
    let engine = match engine_of(handle) {
        Some(engine) => engine,
        None => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid handle\"}"),
    };
    match engine.search(&query) {
        Ok(hits) => {
            let payload = serde_json::json!({ "ok": true, "hits": hits });
            to_java_string(&mut env, &payload.to_string())
        }
        Err(error) => {
            let payload = serde_json::json!({
                "ok": false,
                "code": error.code(),
                "message": error.to_string(),
            });
            to_java_string(&mut env, &payload.to_string())
        }
    }
}

/// Add a torrent by magnet link.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativeAddTorrent(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    magnet: jstring,
) -> jstring {
    let magnet = match env.get_string(&magnet) {
        Ok(value) => value.to_string_lossy().to_string(),
        Err(_) => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid magnet\"}"),
    };
    let engine = match engine_of(handle) {
        Some(engine) => engine,
        None => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid handle\"}"),
    };
    match engine.add_torrent(&magnet) {
        Ok(status) => {
            let payload = serde_json::json!({ "ok": true, "torrent": status });
            to_java_string(&mut env, &payload.to_string())
        }
        Err(error) => {
            let payload = serde_json::json!({
                "ok": false,
                "code": error.code(),
                "message": error.to_string(),
            });
            to_java_string(&mut env, &payload.to_string())
        }
    }
}

/// List the known torrents.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativeListTorrents(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let engine = match engine_of(handle) {
        Some(engine) => engine,
        None => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid handle\"}"),
    };
    let payload = serde_json::json!({ "ok": true, "torrents": engine.list_torrents() });
    to_java_string(&mut env, &payload.to_string())
}

/// Diagnostics of the running engine.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativeDiagnostics(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let engine = match engine_of(handle) {
        Some(engine) => engine,
        None => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid handle\"}"),
    };
    let payload = serde_json::json!({ "ok": true, "diagnostics": engine.diagnostics() });
    to_java_string(&mut env, &payload.to_string())
}

/// Run the adversarial self test.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativeSelftest(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let report = whorrent_core::sim::run_self_test();
    let payload = serde_json::json!({ "ok": true, "report": report });
    to_java_string(&mut env, &payload.to_string())
}

/// Pause a transfer.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativePause(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    id: jstring,
) -> jstring {
    let id = match env.get_string(&id) {
        Ok(value) => value.to_string_lossy().to_string(),
        Err(_) => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid id\"}"),
    };
    let engine = match engine_of(handle) {
        Some(engine) => engine,
        None => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid handle\"}"),
    };
    match engine.pause(&id) {
        Ok(status) => {
            let payload = serde_json::json!({ "ok": true, "torrent": status });
            to_java_string(&mut env, &payload.to_string())
        }
        Err(error) => {
            let payload = serde_json::json!({ "ok": false, "message": error.to_string() });
            to_java_string(&mut env, &payload.to_string())
        }
    }
}

/// Resume a transfer.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativeResume(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    id: jstring,
) -> jstring {
    let id = match env.get_string(&id) {
        Ok(value) => value.to_string_lossy().to_string(),
        Err(_) => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid id\"}"),
    };
    let engine = match engine_of(handle) {
        Some(engine) => engine,
        None => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid handle\"}"),
    };
    match engine.resume(&id) {
        Ok(status) => {
            let payload = serde_json::json!({ "ok": true, "torrent": status });
            to_java_string(&mut env, &payload.to_string())
        }
        Err(error) => {
            let payload = serde_json::json!({ "ok": false, "message": error.to_string() });
            to_java_string(&mut env, &payload.to_string())
        }
    }
}

/// Cancel a transfer and wipe the blinded data.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativeCancel(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
    id: jstring,
) -> jstring {
    let id = match env.get_string(&id) {
        Ok(value) => value.to_string_lossy().to_string(),
        Err(_) => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid id\"}"),
    };
    let engine = match engine_of(handle) {
        Some(engine) => engine,
        None => return to_java_string(&mut env, "{\"ok\":false,\"message\":\"invalid handle\"}"),
    };
    match engine.cancel(&id) {
        Ok(status) => {
            let payload = serde_json::json!({ "ok": true, "torrent": status });
            to_java_string(&mut env, &payload.to_string())
        }
        Err(error) => {
            let payload = serde_json::json!({ "ok": false, "message": error.to_string() });
            to_java_string(&mut env, &payload.to_string())
        }
    }
}

/// Version information.
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativeVersion(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    to_java_string(&mut env, whorrent_core::VERSION)
}

/// Placeholder that keeps the `jbyteArray` import used (helper for future
/// binary transfers).
#[no_mangle]
pub extern "system" fn Java_org_whorrent_core_WhorrentNative_nativePing(
    _env: JNIEnv,
    _class: JClass,
    _data: jbyteArray,
) -> jboolean {
    JNI_TRUE
}

/// The unused `JNI_FALSE` keeps the import list stable for future variants.
#[allow(dead_code)]
fn _unused_false() -> jboolean {
    JNI_FALSE
}

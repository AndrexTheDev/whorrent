//! WebAssembly binding of the BlackBox core.
//!
//! The binding is used by the browser QA console (`web/`), which mirrors the
//! screens of the Android client.  The browser has no threads, therefore the
//! engine is created with `background_threads = false` and the caller drives
//! the overlay with [`BlackBoxEngine::tick`].
//!
//! Every method answers with a JSON document, exactly like the JNI bridge of
//! the Android client, so both front ends share the same data model.

use std::sync::Arc;

use wasm_bindgen::prelude::*;

use blackbox_core::engine::{Engine, EngineConfig};

/// The engine of the browser console.
#[wasm_bindgen]
pub struct BlackBoxEngine {
    engine: Arc<Engine>,
}

fn failure(message: String) -> JsValue {
    JsValue::from_str(&message)
}

fn ok_json<T: serde::Serialize>(value: &T) -> String {
    serde_json::json!({ "ok": true, "value": value }).to_string()
}

fn error_json(error: &blackbox_core::error::Error) -> String {
    serde_json::json!({
        "ok": false,
        "code": error.code(),
        "message": error.to_string(),
    })
    .to_string()
}

#[wasm_bindgen]
impl BlackBoxEngine {
    /// Start an engine.  `config_json` is the serialised [`EngineConfig`].
    #[wasm_bindgen(js_name = start)]
    pub fn start(config_json: &str) -> Result<BlackBoxEngine, JsValue> {
        console_error_panic_hook::set_once();
        let mut config: EngineConfig = serde_json::from_str(config_json)
            .map_err(|error| failure(format!("invalid configuration: {error}")))?;
        // The browser cannot spawn threads, the caller pumps the engine.
        config.background_threads = false;
        let engine = Engine::new(config).map_err(|error| failure(error.to_string()))?;
        Ok(BlackBoxEngine { engine })
    }

    /// The default configuration of the engine as a JSON document.
    ///
    /// The document is the configuration itself.  If the browser cannot
    /// give the console a random seed, the document is an error document
    /// instead: the console must not run with a seed that everybody knows.
    #[wasm_bindgen(js_name = defaultConfig)]
    pub fn default_config() -> String {
        // The seed of the console is random: it drives the blind queries and
        // the reply paths, a fixed seed would let an operator link them.
        let mut config = match EngineConfig::randomised() {
            Ok(config) => config,
            Err(error) => return error_json(&error),
        };
        config.background_threads = false;
        serde_json::to_string(&config).unwrap_or_else(|_| "{}".to_string())
    }

    /// Drive the overlay by one round.
    pub fn tick(&self) -> bool {
        self.engine.tick()
    }

    /// Run `rounds` rounds of the overlay.
    #[wasm_bindgen(js_name = tickMany)]
    pub fn tick_many(&self, rounds: u32) -> bool {
        let mut progressed = false;
        for _ in 0..rounds {
            progressed |= self.engine.tick();
        }
        progressed
    }

    /// Blind search in the split PIR index.
    pub fn search(&self, query: &str) -> String {
        match self.engine.search(query) {
            Ok(hits) => ok_json(&hits),
            Err(error) => error_json(&error),
        }
    }

    /// Add a torrent by magnet link.
    #[wasm_bindgen(js_name = addTorrent)]
    pub fn add_torrent(&self, magnet: &str) -> String {
        match self.engine.add_torrent(magnet) {
            Ok(status) => ok_json(&status),
            Err(error) => error_json(&error),
        }
    }

    /// List the known transfers.
    #[wasm_bindgen(js_name = listTorrents)]
    pub fn list_torrents(&self) -> String {
        ok_json(&self.engine.list_torrents())
    }

    /// Diagnostics of the running engine.
    pub fn diagnostics(&self) -> String {
        ok_json(&self.engine.diagnostics())
    }

    /// Stop the engine.
    ///
    /// The browser has no threads and the caller pumps the engine, but an
    /// engine that is replaced has to be stopped before it is released:
    /// the workers that it may have started have to end.
    pub fn shutdown(&self) {
        self.engine.shutdown();
    }

    /// Pause a transfer.
    pub fn pause(&self, id: &str) -> String {
        match self.engine.pause(id) {
            Ok(status) => ok_json(&status),
            Err(error) => error_json(&error),
        }
    }

    /// Resume a transfer.
    pub fn resume(&self, id: &str) -> String {
        match self.engine.resume(id) {
            Ok(status) => ok_json(&status),
            Err(error) => error_json(&error),
        }
    }

    /// Cancel a transfer and wipe the blinded data.
    pub fn cancel(&self, id: &str) -> String {
        match self.engine.cancel(id) {
            Ok(status) => ok_json(&status),
            Err(error) => error_json(&error),
        }
    }

    /// Remove every blinded file of the engine and forget its transfers.
    pub fn wipe(&self) -> String {
        match self.engine.wipe_store() {
            Ok(forgotten) => ok_json(&serde_json::json!({ "forgotten": forgotten })),
            Err(error) => error_json(&error),
        }
    }

    /// Publish a content of this node and serve it.
    ///
    /// `data_hex` is the payload as hexadecimal text and `keywords_json` a
    /// JSON array of additional words.  The answer carries the magnet
    /// link, exactly like the JNI bridge of the Android client.
    pub fn publish(
        &self,
        name: &str,
        data_hex: &str,
        keywords_json: &str,
        discoverable: bool,
    ) -> String {
        // The copy of the payload that this call makes is wiped when the
        // publication is done, on the failing path as well: the payload is the
        // cleartext of a content (roadmap item 1.5).
        let data = match hex::decode(data_hex.trim()).map(zeroize::Zeroizing::new) {
            Ok(data) => data,
            Err(error) => {
                return serde_json::json!({
                    "ok": false,
                    "code": "invalid_argument",
                    "message": format!("the payload is not hexadecimal text: {error}"),
                })
                .to_string()
            }
        };
        let keywords: Vec<String> = if keywords_json.trim().is_empty() {
            Vec::new()
        } else {
            match serde_json::from_str::<Vec<String>>(keywords_json) {
                Ok(list) => list,
                Err(error) => {
                    return serde_json::json!({
                        "ok": false,
                        "code": "invalid_argument",
                        "message": format!(
                            "the keywords are not a JSON array of strings: {error}"
                        ),
                    })
                    .to_string()
                }
            }
        };
        match self.engine.publish(name, data.to_vec(), &keywords, discoverable) {
            Ok(publication) => ok_json(&publication),
            Err(error) => error_json(&error),
        }
    }

    /// Withdraw a content that this node published.
    ///
    /// `content_id_hex` is the spelling that `publish` answered with.  A
    /// withdrawal of this directory does not revoke a magnet link and does
    /// not reach a client that already has the bytes.
    pub fn withdraw(&self, content_id_hex: &str) -> String {
        let bytes = match hex::decode(content_id_hex.trim()) {
            Ok(bytes) => bytes,
            Err(error) => {
                return serde_json::json!({
                    "ok": false,
                    "code": "invalid_argument",
                    "message": format!("the content id is not hexadecimal text: {error}"),
                })
                .to_string()
            }
        };
        if bytes.len() != blackbox_core::torrent::CONTENT_ID_LEN {
            return serde_json::json!({
                "ok": false,
                "code": "invalid_argument",
                "message": "invalid content id",
            })
            .to_string();
        }
        let mut content_id = [0u8; blackbox_core::torrent::CONTENT_ID_LEN];
        content_id.copy_from_slice(&bytes);
        match self.engine.withdraw(content_id) {
            Ok(withdrawn) => ok_json(&serde_json::json!({ "withdrawn": withdrawn })),
            Err(error) => error_json(&error),
        }
    }

    /// The contents that this node serves.
    ///
    /// The content id is spelled in hexadecimal, the way `publish` spells
    /// it, so that `withdraw` takes the id the caller already has.
    pub fn served(&self) -> String {
        let served: Vec<serde_json::Value> = self
            .engine
            .served()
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
        ok_json(&served)
    }

    /// Run the adversarial self test.
    #[wasm_bindgen(js_name = selfTest)]
    pub fn self_test() -> String {
        let report = blackbox_core::sim::run_self_test();
        ok_json(&report)
    }

    /// The version of the core.
    pub fn version() -> String {
        blackbox_core::VERSION.to_string()
    }
}

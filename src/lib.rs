//! Browser client for Catbird’s end-to-end encrypted chat.
//!
//! Use `WasmMlsClient` in a dedicated Web Worker. The JavaScript
//! `openAsync` method takes the account and device identifiers, delivery
//! service and PDS endpoints, and the hex-encoded database key. It opens
//! encrypted SQLite in the origin-private file system (OPFS) through a
//! synchronous access-handle pool.
//!
//! Bind the signed-in Petrel session to the client, check Spaces
//! eligibility, then enroll the device and call `sync`. The client exposes
//! conversation, message, membership, invite-link and history backup
//! operations. See the [worker integration example](https://github.com/joshlacal/catbird-mls-web#open-the-browser-client).

#![allow(dead_code, clippy::arc_with_non_send_sync, clippy::type_complexity)]
// A `RefCell` guard held across `.await` panics ("already borrowed") when another
// worker call re-enters while the future is suspended, which poisons the wasm instance.
#![deny(clippy::await_holding_refcell_ref)]

// Target-independent protocol constants (`0x0010`), clean-leaf capabilities,
// and local storage generation-stamp validation compile on both native host
// (so `cargo test --lib` runs real OpenMLS `0x0010` + generation tests) and
// `wasm32-unknown-unknown`. Browser OPFS SQLite and JS bindings stay gated
// behind `#[cfg(target_arch = "wasm32")]`.
pub mod protocol;
pub mod security_policy;

pub use protocol::{
    clean_leaf_capabilities, validate_local_state_generation, LocalStateOpenAction,
    UnsupportedDataGenerationError, CHAT_DATA_GENERATION, CHAT_DATA_GENERATION_KEY, CIPHERSUITE,
    CIPHERSUITE_ID, CIPHERSUITE_NAME, LOCAL_STATE_FORMAT_KEY, LOCAL_STATE_FORMAT_VERSION,
};

#[cfg(target_arch = "wasm32")]
mod browser_exports;
#[cfg(target_arch = "wasm32")]
mod browser_session;
#[cfg(target_arch = "wasm32")]
mod browser_transport;
#[cfg(target_arch = "wasm32")]
pub mod mls_storage;
#[cfg(target_arch = "wasm32")]
pub mod sqlite_conn;
#[cfg(target_arch = "wasm32")]
mod strict_projection;
#[cfg(target_arch = "wasm32")]
mod wasm_archive;
#[cfg(target_arch = "wasm32")]
mod wasm_archive_policy;
#[cfg(target_arch = "wasm32")]
mod wasm_archive_space;
#[cfg(target_arch = "wasm32")]
pub mod wasm_auth;
#[cfg(target_arch = "wasm32")]
pub mod wasm_client;
#[cfg(target_arch = "wasm32")]
mod wasm_client_c33;
#[cfg(target_arch = "wasm32")]
mod wasm_client_group_creation;
#[cfg(target_arch = "wasm32")]
mod wasm_client_invite_links;
#[cfg(target_arch = "wasm32")]
mod wasm_client_mutations;
#[cfg(target_arch = "wasm32")]
mod wasm_client_sync;

#[cfg(target_arch = "wasm32")]
use std::cell::RefCell;

#[cfg(target_arch = "wasm32")]
use js_sys::Array;
#[cfg(target_arch = "wasm32")]
use serde::{Deserialize, Serialize};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

#[cfg(target_arch = "wasm32")]
const MAX_CONVERSATION_ITEMS: usize = 10_000;
#[cfg(target_arch = "wasm32")]
const DEFAULT_PUBLIC_PROXY_DID: &str = "did:web:chat.catbird.blue#atproto_mls";

// ---------------------------------------------------------------------------
// Re-exports
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub use browser_transport::{
    catbird_mls_clear_signer_bridge, catbird_mls_has_signer_bridge,
    catbird_mls_prepare_signed_request, catbird_mls_prepare_unsigned_request,
    catbird_mls_set_signer_bridge,
};
#[cfg(target_arch = "wasm32")]
pub use mls_storage::WasmSqliteStorage;
#[cfg(target_arch = "wasm32")]
pub use sqlite_conn::{SqliteConn, WasmSqliteError};
#[cfg(target_arch = "wasm32")]
pub use wasm_auth::WasmAuthClient;
#[cfg(target_arch = "wasm32")]
pub use wasm_client::{verify_golden_manifest, verify_golden_transcript_json, WasmMlsClient};
#[cfg(target_arch = "wasm32")]
pub use wasm_client_invite_links::parse_invite_link_url_js;

// ---------------------------------------------------------------------------
// Panic hook
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(start)]
pub fn init() {
    console_error_panic_hook::set_once();
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn catbird_mls_ping() -> String {
    "catbird-mls-web ready".to_string()
}

/// Active Catbird Chat local storage data generation stamp (`2026-12-pq0010`).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn catbird_mls_chat_data_generation() -> String {
    CHAT_DATA_GENERATION.to_string()
}

/// Active Catbird Chat MLS cipher suite name (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn catbird_mls_ciphersuite_name() -> String {
    CIPHERSUITE_NAME.to_string()
}

// ---------------------------------------------------------------------------
// Error helper macro + Public ATProto helper state
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
macro_rules! js_err {
    ($($arg:tt)*) => {
        JsValue::from_str(&format!($($arg)*))
    };
}

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Default)]
struct PublicApiState {
    base_url: String,
    proxy_did: String,
    auth_token: Option<String>,
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    static PUBLIC_API_STATE: RefCell<PublicApiState> = RefCell::new(PublicApiState {
        base_url: String::new(),
        proxy_did: DEFAULT_PUBLIC_PROXY_DID.to_string(),
        auth_token: None,
    });
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn sync_public_api_state(base_url: &str, home_ds_did: &str, auth_token: Option<&str>) {
    PUBLIC_API_STATE.with(|cell| {
        let mut s = cell.borrow_mut();
        if !base_url.trim().is_empty() {
            s.base_url = base_url.trim().trim_end_matches('/').to_string();
        }
        if !home_ds_did.trim().is_empty() {
            let bare = home_ds_did.trim().split('#').next().unwrap_or("");
            if !bare.is_empty() {
                s.proxy_did = format!("{bare}#atproto_mls");
            }
        }
        s.auth_token = auth_token.map(str::to_string);
    });
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn catbird_mls_set_auth(_did: String, token: String) -> Result<(), JsValue> {
    crate::browser_session::advance();
    PUBLIC_API_STATE.with(|cell| {
        cell.borrow_mut().auth_token = Some(token).filter(|t| !t.trim().is_empty());
    });
    Ok(())
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn catbird_mls_clear_auth() -> Result<(), JsValue> {
    crate::browser_session::advance();
    PUBLIC_API_STATE.with(|cell| {
        cell.borrow_mut().auth_token = None;
    });
    Ok(())
}

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileView {
    pub did: String,
    pub handle: String,
    pub display_name: Option<String>,
    pub avatar: Option<String>,
}

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResult {
    pub did: String,
    pub handle: String,
    pub display_name: Option<String>,
    pub avatar: Option<String>,
}

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptInStatusResult {
    pub did: String,
    pub opted_in: bool,
}

#[cfg(target_arch = "wasm32")]
fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(value).map_err(|e| js_err!("Serialization failed: {}", e))
}

#[cfg(target_arch = "wasm32")]
fn array_to_strings(arr: &Array) -> Vec<String> {
    arr.iter().filter_map(|v| v.as_string()).collect()
}

#[cfg(target_arch = "wasm32")]
fn proxy_client(proxy_did: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Ok(value) = reqwest::header::HeaderValue::from_str(proxy_did) {
        headers.insert("atproto-proxy", value);
    }
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

#[cfg(target_arch = "wasm32")]
fn public_api_credentials() -> Result<(String, String, String), JsValue> {
    if let Some((base_url, token, proxy_did)) = PUBLIC_API_STATE.with(|cell| {
        let s = cell.borrow();
        s.auth_token
            .clone()
            .map(|tok| (s.base_url.clone(), tok, s.proxy_did.clone()))
    }) {
        return Ok((base_url, token, proxy_did));
    }
    Err(js_err!("Not authenticated"))
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn public_api_auth_token() -> Option<String> {
    public_api_credentials()
        .ok()
        .map(|(_, tok, _)| tok)
        .filter(|s| !s.trim().is_empty())
}

// ---------------------------------------------------------------------------
// Profile commands
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
pub fn catbird_mls_get_profiles(
    dids: Array,
) -> impl std::future::Future<Output = Result<JsValue, JsValue>> {
    crate::browser_session::run(async move {
        let dids = array_to_strings(&dids);
        if dids.is_empty() {
            return to_js(&Vec::<ProfileView>::new());
        }
        if dids.len() > MAX_CONVERSATION_ITEMS {
            return Err(js_err!("profile request exceeded the item ceiling"));
        }

        let client = reqwest::Client::new();
        let mut profiles = Vec::with_capacity(dids.len());
        // app.bsky.actor.getProfiles has a hard 25-actor request limit. Chunking
        // here also gives callers a deterministic item ceiling per HTTP request.
        for chunk in dids.chunks(25) {
            let mut url =
                reqwest::Url::parse("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfiles")
                    .map_err(|e| js_err!("URL parse error: {}", e))?;
            for did in chunk {
                url.query_pairs_mut().append_pair("actors", did);
            }

            let out = crate::wasm_client_sync::send_bounded_http(
                client.get(url),
                crate::security_policy::MAX_PUBLIC_API_RESPONSE_BYTES,
                crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
                crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
            )
            .await
            .map_err(|e| js_err!("Profile fetch failed: {}", e))?;

            if !(200..300).contains(&out.status) {
                return Err(js_err!("Profile fetch failed: {}", out.status));
            }

            let data: serde_json::Value = serde_json::from_slice(&out.body)
                .map_err(|e| js_err!("Profile parse failed: {}", e))?;

            if let Some(arr) = data["profiles"].as_array() {
                if arr.len() > 25 {
                    return Err(js_err!(
                        "Profile response exceeded the 25-item page ceiling"
                    ));
                }
                if profiles.len().saturating_add(arr.len()) > MAX_CONVERSATION_ITEMS {
                    return Err(js_err!("profile results exceeded the item ceiling"));
                }
                profiles.extend(arr.iter().map(|p| ProfileView {
                    did: p["did"].as_str().unwrap_or("").to_string(),
                    handle: p["handle"].as_str().unwrap_or("").to_string(),
                    display_name: p["displayName"].as_str().map(str::to_string),
                    avatar: p["avatar"].as_str().map(str::to_string),
                }));
            }
        }

        to_js(&profiles)
    })
}

#[cfg(target_arch = "wasm32")]
pub fn catbird_mls_search_users(
    query: String,
) -> impl std::future::Future<Output = Result<JsValue, JsValue>> {
    crate::browser_session::run(async move {
        if query.trim().is_empty() {
            return to_js(&Vec::<SearchResult>::new());
        }

        let client = reqwest::Client::new();
        let url = reqwest::Url::parse_with_params(
            "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActorsTypeahead",
            &[("q", query.as_str()), ("limit", "10")],
        )
        .map_err(|e| js_err!("URL parse error: {}", e))?;

        let out = crate::wasm_client_sync::send_bounded_http(
            client.get(url),
            crate::security_policy::MAX_PUBLIC_API_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| js_err!("Search failed: {}", e))?;

        if !(200..300).contains(&out.status) {
            return Err(js_err!("Search failed: {}", out.status));
        }

        let data: serde_json::Value =
            serde_json::from_slice(&out.body).map_err(|e| js_err!("Search parse failed: {}", e))?;

        let results: Vec<SearchResult> = data["actors"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|a| SearchResult {
                        did: a["did"].as_str().unwrap_or("").to_string(),
                        handle: a["handle"].as_str().unwrap_or("").to_string(),
                        display_name: a["displayName"].as_str().map(str::to_string),
                        avatar: a["avatar"].as_str().map(str::to_string),
                    })
                    .collect()
            })
            .unwrap_or_default();

        to_js(&results)
    })
}

#[cfg(target_arch = "wasm32")]
pub fn catbird_mls_check_opt_in_status(
    dids: Array,
) -> impl std::future::Future<Output = Result<JsValue, JsValue>> {
    crate::browser_session::run(async move {
        let dids = array_to_strings(&dids);
        if dids.is_empty() {
            return to_js(&Vec::<OptInStatusResult>::new());
        }

        let (base_url, auth_token, proxy_did) = public_api_credentials()?;
        if base_url.is_empty() {
            return Err(js_err!("MLS base URL is not configured"));
        }

        let dids_param = dids.join(",");
        let url = format!(
            "{}/xrpc/blue.catbird.chat.getDevices?dids={}",
            base_url, dids_param
        );

        let client = proxy_client(&proxy_did);
        let out = crate::wasm_client_sync::send_bounded_http(
            client.get(&url).bearer_auth(&auth_token),
            crate::security_policy::MAX_PUBLIC_API_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| js_err!("check_opt_in_status failed: {}", e))?;

        if !(200..300).contains(&out.status) {
            let body = String::from_utf8_lossy(&out.body);
            return Err(js_err!(
                "check_opt_in_status failed ({}): {}",
                out.status,
                body
            ));
        }

        let output: serde_json::Value = serde_json::from_slice(&out.body)
            .map_err(|e| js_err!("check_opt_in_status parse failed: {}", e))?;

        let statuses: Vec<OptInStatusResult> = output["statuses"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .map(|s| OptInStatusResult {
                        did: s["did"].as_str().unwrap_or("").to_string(),
                        opted_in: s["optedIn"].as_bool().unwrap_or(false),
                    })
                    .collect()
            })
            .unwrap_or_default();

        to_js(&statuses)
    })
}

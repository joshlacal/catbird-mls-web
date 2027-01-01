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

// Target-independent protocol constants (`0x0010`), clean-leaf capabilities,
// and local storage generation-stamp validation compile on both native host
// (so `cargo test --lib` runs real OpenMLS `0x0010` + generation tests) and
// `wasm32-unknown-unknown`. Browser OPFS SQLite and JS bindings stay gated
// behind `#[cfg(target_arch = "wasm32")]`.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) mod interaction_wire;
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) mod message_search;
pub mod protocol;
pub mod security_policy;
pub mod wasm_error;

pub use protocol::{
    clean_leaf_capabilities, validate_local_state_generation, LocalStateOpenAction,
    UnsupportedDataGenerationError, CHAT_DATA_GENERATION, CHAT_DATA_GENERATION_KEY, CIPHERSUITE,
    CIPHERSUITE_ID, CIPHERSUITE_NAME, LOCAL_STATE_FORMAT_KEY, LOCAL_STATE_FORMAT_VERSION,
};
pub use wasm_error::{OpfsErrorKind, WasmErrorCategory, WasmErrorPayload, WasmRecoveryAction};

#[cfg(target_arch = "wasm32")]
mod browser_exports;
#[cfg(target_arch = "wasm32")]
mod browser_session;
#[cfg(all(target_arch = "wasm32", feature = "golden-conformance"))]
mod golden_conformance;
#[cfg(target_arch = "wasm32")]
pub mod mls_storage;
#[cfg(target_arch = "wasm32")]
pub mod sqlite_conn;
#[cfg(target_arch = "wasm32")]
mod wasm_archive;
#[cfg(target_arch = "wasm32")]
mod wasm_archive_policy;
#[cfg(target_arch = "wasm32")]
mod wasm_archive_space;
#[cfg(target_arch = "wasm32")]
pub mod wasm_auth;
#[cfg(target_arch = "wasm32")]
mod wasm_channel_archive;
#[cfg(target_arch = "wasm32")]
mod wasm_channel_scaling;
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
mod wasm_od1c;
#[cfg(target_arch = "wasm32")]
mod wasm_util;
#[cfg(target_arch = "wasm32")]
mod wasm_workspaces;

#[cfg(target_arch = "wasm32")]
use std::cell::RefCell;

#[cfg(target_arch = "wasm32")]
use js_sys::Array;
use serde::{Deserialize, Serialize};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;
#[cfg(target_arch = "wasm32")]
use zeroize::Zeroizing;

#[cfg(target_arch = "wasm32")]
const MAX_CONVERSATION_ITEMS: usize = 10_000;
#[cfg(target_arch = "wasm32")]
const DEFAULT_PUBLIC_PROXY_DID: &str = "did:web:chat.catbird.blue#atproto_mls";

// ---------------------------------------------------------------------------
// Re-exports
// ---------------------------------------------------------------------------

#[cfg(all(target_arch = "wasm32", feature = "golden-conformance"))]
pub use golden_conformance::{verify_golden_manifest, verify_golden_transcript_json};
#[cfg(target_arch = "wasm32")]
pub use mls_storage::WasmSqliteStorage;
#[cfg(target_arch = "wasm32")]
pub use sqlite_conn::{SqliteConn, WasmSqliteError};
#[cfg(target_arch = "wasm32")]
pub use wasm_auth::WasmAuthClient;
#[cfg(target_arch = "wasm32")]
pub use wasm_channel_archive::{
    should_clear_shard_records_on_voluntary_leave_js, verify_partridge_v2_golden_vectors_js,
};
#[cfg(target_arch = "wasm32")]
pub use wasm_channel_scaling::{
    compute_canonical_roster_hash_js, compute_committer_jitter_delay_ms_js,
    default_channel_notification_mode_js, should_run_channel_pcs_self_update_js,
    validate_batch_composition_js,
};
#[cfg(target_arch = "wasm32")]
pub use wasm_client::WasmMlsClient;
#[cfg(target_arch = "wasm32")]
pub use wasm_client_invite_links::parse_invite_link_url_js;
#[cfg(target_arch = "wasm32")]
pub use wasm_od1c::{
    channel_space_group_did_js, compute_channel_auth_outage_state_js, delegation_token_audience_js,
    evaluate_delegation_refresh_slot_js, is_legacy_pds_spaces_unsupported_js,
    strip_static_invite_secret_from_channel_record_json_js,
};
#[cfg(target_arch = "wasm32")]
pub use wasm_workspaces::{
    channels_space_uri_js, require_personal_mls_identity_js, resolve_mls_actor_identity_js,
    validate_workspace_binding_js, verify_two_way_workspace_binding_js, workspace_space_uri_js,
};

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

/// Pause the OPFS SAH pool and release the origin-wide Web Lock after closing
/// all databases in this Worker (for clean multi-tab hand-off before termination).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn catbird_mls_release_opfs_lock() -> Result<(), JsValue> {
    sqlite_conn::SqliteConn::release_opfs_owner().map_err(wasm_error::sqlite_to_js_err)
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
#[derive(Clone, Default)]
struct PublicApiState {
    base_url: String,
    proxy_did: String,
    auth_token: Option<Zeroizing<String>>,
    petrel_auth: Option<(String, std::rc::Rc<crate::wasm_auth::WasmAuthInner>)>,
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    static PUBLIC_API_STATE: RefCell<PublicApiState> = RefCell::new(PublicApiState {
        base_url: String::new(),
        proxy_did: DEFAULT_PUBLIC_PROXY_DID.to_string(),
        auth_token: None,
        petrel_auth: None,
    });
}

#[cfg(target_arch = "wasm32")]
fn normalize_public_proxy_did(proxy_did: &str) -> Option<String> {
    let trimmed = proxy_did.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('#') {
        Some(trimmed.to_string())
    } else {
        Some(format!("{trimmed}#atproto_mls"))
    }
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
        s.auth_token = auth_token
            .filter(|t| !t.trim().is_empty())
            .map(|t| Zeroizing::new(t.to_string()));
    });
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn sync_public_api_petrel_auth(
    base_url: &str,
    home_ds_did: &str,
    petrel_auth: Option<(String, std::rc::Rc<crate::wasm_auth::WasmAuthInner>)>,
) {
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
        s.petrel_auth = petrel_auth;
    });
}

/// Configure the MLS delivery service base URL and optional `atproto-proxy` DID
/// used by standalone public helpers such as `catbird_mls_check_opt_in_status`.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn catbird_mls_configure_public_api(
    base_url: String,
    proxy_did: Option<String>,
) -> Result<(), JsValue> {
    let trimmed_base = base_url.trim().trim_end_matches('/');
    if trimmed_base.is_empty() {
        return Err(js_err!("MLS base URL must not be empty"));
    }
    let normalized_proxy = proxy_did.as_deref().and_then(normalize_public_proxy_did);
    PUBLIC_API_STATE.with(|cell| {
        let mut s = cell.borrow_mut();
        s.base_url = trimmed_base.to_string();
        if let Some(proxy) = normalized_proxy {
            s.proxy_did = proxy;
        }
    });
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn purge_legacy_local_storage_sessions() {
    if let Some(Ok(Some(storage))) = web_sys::window().map(|w| w.local_storage()) {
        for prefix in ["catbird-mls", "catbird_mls"] {
            let _ = storage.remove_item(&format!("{prefix}_session_id"));
            let _ = storage.remove_item(&format!("{prefix}_user_did"));
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
pub fn catbird_mls_set_auth(_did: String, token: String) -> Result<(), JsValue> {
    crate::browser_session::advance();
    let token = Zeroizing::new(token);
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
        let mut s = cell.borrow_mut();
        s.auth_token = None;
        s.petrel_auth = None;
    });
    purge_legacy_local_storage_sessions();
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptInStatusResult {
    pub did: String,
    pub opted_in: bool,
}

/// Build the URL-encoded `blue.catbird.chat.getDevices` request URL for the given DIDs,
/// validating that `base_url` is a safe public `https://` endpoint before any token is minted.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn build_get_devices_url(base_url: &str, dids: &[String]) -> Result<url::Url, String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("MLS base URL is not configured".to_string());
    }
    let validated = crate::security_policy::validate_https_endpoint(trimmed)?;
    let endpoint = format!("{validated}/xrpc/blue.catbird.chat.getDevices");
    let dids_param = dids.join(",");
    url::Url::parse_with_params(&endpoint, &[("dids", dids_param.as_str())])
        .map_err(|e| format!("URL parse error: {e}"))
}

/// Parse a `blue.catbird.chat.getDevices` JSON payload (`{"devices": [...]}`) into per-DID
/// opt-in flags preserving the caller's requested DID order.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn parse_opt_in_statuses_from_devices(
    requested_dids: &[String],
    output: &serde_json::Value,
) -> Vec<OptInStatusResult> {
    let mut enrolled_dids = std::collections::HashSet::new();
    if let Some(devices) = output.get("devices").and_then(|v| v.as_array()) {
        for dev in devices {
            if let Some(dev_did) = dev.get("did").and_then(|v| v.as_str()) {
                enrolled_dids.insert(dev_did);
            }
        }
    }
    requested_dids
        .iter()
        .map(|target| OptInStatusResult {
            did: target.clone(),
            opted_in: enrolled_dids.contains(target.as_str()),
        })
        .collect()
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
fn public_api_credentials() -> Result<(String, Zeroizing<String>, String), JsValue> {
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
pub(crate) fn public_api_auth_token() -> Option<Zeroizing<String>> {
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

        use futures_util::stream::{self, StreamExt};

        const PROFILE_CHUNK_CONCURRENCY: usize = 3;
        let client = reqwest::Client::new();
        let chunks: Vec<Vec<String>> = dids.chunks(25).map(|chunk| chunk.to_vec()).collect();
        let mut profiles = Vec::with_capacity(dids.len());
        // app.bsky.actor.getProfiles has a hard 25-actor request limit. Bounded
        // concurrent chunking avoids serial round-trips without overloading AppView.
        let mut chunk_stream = stream::iter(chunks.into_iter().map(|chunk| {
            let client = client.clone();
            async move {
                let mut url = reqwest::Url::parse(
                    "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfiles",
                )
                .map_err(|e| js_err!("URL parse error: {}", e))?;
                for did in &chunk {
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

                let mut chunk_profiles = Vec::new();
                if let Some(arr) = data["profiles"].as_array() {
                    if arr.len() > 25 {
                        return Err(js_err!(
                            "Profile response exceeded the 25-item page ceiling"
                        ));
                    }
                    chunk_profiles.extend(arr.iter().map(|p| ProfileView {
                        did: p["did"].as_str().unwrap_or("").to_string(),
                        handle: p["handle"].as_str().unwrap_or("").to_string(),
                        display_name: p["displayName"].as_str().map(str::to_string),
                        avatar: p["avatar"].as_str().map(str::to_string),
                    }));
                }
                Ok::<Vec<ProfileView>, JsValue>(chunk_profiles)
            }
        }))
        .buffered(PROFILE_CHUNK_CONCURRENCY);

        while let Some(chunk_res) = chunk_stream.next().await {
            let chunk_profiles = chunk_res?;
            if profiles.len().saturating_add(chunk_profiles.len()) > MAX_CONVERSATION_ITEMS {
                return Err(js_err!("profile results exceeded the item ceiling"));
            }
            profiles.extend(chunk_profiles);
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

        let petrel_snapshot = PUBLIC_API_STATE.with(|cell| {
            let s = cell.borrow();
            s.petrel_auth.as_ref().map(|(did, inner)| {
                (
                    s.base_url.clone(),
                    s.proxy_did.clone(),
                    did.clone(),
                    std::rc::Rc::clone(inner),
                )
            })
        });

        let (url, auth_token, proxy_did) =
            if let Some((base_url, proxy_did, account_did, inner)) = petrel_snapshot {
                let url = build_get_devices_url(&base_url, &dids).map_err(|e| js_err!("{}", e))?;
                let audience = if proxy_did.is_empty() {
                    DEFAULT_PUBLIC_PROXY_DID.to_string()
                } else {
                    proxy_did
                };
                let jwt = Zeroizing::new(
                    inner
                        .service_token(&account_did, &audience, "blue.catbird.chat.getDevices")
                        .await
                        .map_err(|e| js_err!("check_opt_in_status service auth failed: {}", e))?,
                );
                (url, jwt, audience)
            } else {
                let (base_url, auth_token, proxy_did) = public_api_credentials()?;
                let url = build_get_devices_url(&base_url, &dids).map_err(|e| js_err!("{}", e))?;
                (url, auth_token, proxy_did)
            };

        let client = proxy_client(&proxy_did);
        let out = crate::wasm_client_sync::send_bounded_http(
            client.get(url).bearer_auth(auth_token.as_str()),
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

        let statuses = parse_opt_in_statuses_from_devices(&dids, &output);
        to_js(&statuses)
    })
}

#[cfg(test)]
mod opt_in_tests {
    use super::*;

    #[test]
    fn build_get_devices_url_encodes_dids_and_trims_trailing_slash() {
        let dids = vec![
            "did:plc:alice123".to_string(),
            "did:web:example.com:user&x=1".to_string(),
        ];
        let url = build_get_devices_url("https://chat.catbird.blue/", &dids).unwrap();
        assert_eq!(url.scheme(), "https");
        assert_eq!(url.host_str(), Some("chat.catbird.blue"));
        assert_eq!(url.path(), "/xrpc/blue.catbird.chat.getDevices");
        let raw_query = url.query().expect("query string present");
        assert!(
            raw_query.contains("%3A") && raw_query.contains("%2C") && raw_query.contains("%26"),
            "expected URL-encoded query parameters, got: {raw_query}"
        );
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            pairs,
            vec![(
                "dids".to_string(),
                "did:plc:alice123,did:web:example.com:user&x=1".to_string()
            )]
        );
    }

    #[test]
    fn build_get_devices_url_rejects_empty_base_url() {
        let err = build_get_devices_url("   ", &["did:plc:alice".to_string()]).unwrap_err();
        assert!(err.contains("MLS base URL is not configured"));
    }

    #[test]
    fn build_get_devices_url_rejects_unsafe_endpoints() {
        let dids = vec!["did:plc:alice".to_string()];
        for bad in [
            "http://chat.catbird.blue",
            "https://localhost",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://192.168.1.5",
            "https://[::1]",
            "https://user:pass@chat.catbird.blue",
            "https://chat.catbird.blue?injected=1",
            "https://chat.catbird.blue#frag",
        ] {
            assert!(
                build_get_devices_url(bad, &dids).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn build_get_devices_url_percent_encodes_query_injection_characters() {
        let dids = vec![
            "did:plc:alice&extra=1#frag%20".to_string(),
            "did:plc:bob=2".to_string(),
        ];
        let url = build_get_devices_url("https://chat.catbird.blue:443/", &dids).unwrap();
        assert_eq!(
            url.origin().ascii_serialization(),
            "https://chat.catbird.blue"
        );
        let raw_query = url.query().expect("query string present");
        assert!(raw_query.contains("%26"), "expected & encoded: {raw_query}");
        assert!(raw_query.contains("%3D"), "expected = encoded: {raw_query}");
        assert!(raw_query.contains("%23"), "expected # encoded: {raw_query}");
        assert!(raw_query.contains("%25"), "expected % encoded: {raw_query}");
        assert!(url.fragment().is_none());
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            pairs,
            vec![(
                "dids".to_string(),
                "did:plc:alice&extra=1#frag%20,did:plc:bob=2".to_string()
            )]
        );
    }

    #[test]
    fn parse_opt_in_statuses_from_devices_marks_present_and_absent_dids() {
        let requested = vec![
            "did:plc:alice".to_string(),
            "did:plc:bob".to_string(),
            "did:web:carol.example".to_string(),
        ];
        let payload = serde_json::json!({
            "devices": [
                { "did": "did:plc:alice", "deviceId": "dev-1" },
                { "did": "did:plc:alice", "deviceId": "dev-2" },
                { "did": "did:web:carol.example", "deviceId": "dev-3" }
            ]
        });

        let statuses = parse_opt_in_statuses_from_devices(&requested, &payload);
        assert_eq!(
            statuses,
            vec![
                OptInStatusResult {
                    did: "did:plc:alice".to_string(),
                    opted_in: true,
                },
                OptInStatusResult {
                    did: "did:plc:bob".to_string(),
                    opted_in: false,
                },
                OptInStatusResult {
                    did: "did:web:carol.example".to_string(),
                    opted_in: true,
                },
            ]
        );
    }

    #[test]
    fn parse_opt_in_statuses_from_devices_handles_missing_devices_array() {
        let requested = vec!["did:plc:alice".to_string()];
        let payload = serde_json::json!({});
        let statuses = parse_opt_in_statuses_from_devices(&requested, &payload);
        assert_eq!(
            statuses,
            vec![OptInStatusResult {
                did: "did:plc:alice".to_string(),
                opted_in: false,
            }]
        );
    }
}

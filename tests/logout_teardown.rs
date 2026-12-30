//! Browser-window checks for `catbird_mls_set_auth` / `catbird_mls_clear_auth`
//! `window.localStorage` hygiene and public API credential clearing.
#![cfg(target_arch = "wasm32")]

use catbird_mls_web::{
    catbird_mls_check_opt_in_status, catbird_mls_clear_auth, catbird_mls_configure_public_api,
    catbird_mls_set_auth,
};
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

#[wasm_bindgen_test]
async fn set_auth_does_not_write_local_storage_and_clear_auth_purges_legacy_keys() {
    let storage = web_sys::window()
        .expect("browser window")
        .local_storage()
        .expect("localStorage getter")
        .expect("localStorage available");

    // Seed legacy plaintext session keys left by older builds, plus an unrelated host key.
    storage
        .set_item("catbird-mls_session_id", "stale-legacy-token-1")
        .unwrap();
    storage
        .set_item("catbird-mls_user_did", "did:plc:legacy1")
        .unwrap();
    storage
        .set_item("catbird_mls_session_id", "stale-legacy-token-2")
        .unwrap();
    storage
        .set_item("catbird_mls_user_did", "did:plc:legacy2")
        .unwrap();
    storage
        .set_item("unrelated_host_session_id", "keep-me")
        .unwrap();

    catbird_mls_configure_public_api("https://chat.catbird.blue".into(), None).unwrap();
    catbird_mls_set_auth(
        "did:plc:alice".into(),
        "live-bearer-token-never-stored".into(),
    )
    .unwrap();

    // `catbird_mls_set_auth` must never write the bearer token to `window.localStorage`.
    let len = storage.length().unwrap();
    for idx in 0..len {
        if let Some(key) = storage.key(idx).unwrap() {
            let val = storage.get_item(&key).unwrap().unwrap_or_default();
            assert_ne!(
                val, "live-bearer-token-never-stored",
                "bearer token leaked into localStorage under key `{key}`"
            );
        }
    }

    // `catbird_mls_clear_auth` must clear in-memory credentials and purge legacy localStorage keys.
    catbird_mls_clear_auth().unwrap();

    for legacy_key in [
        "catbird-mls_session_id",
        "catbird-mls_user_did",
        "catbird_mls_session_id",
        "catbird_mls_user_did",
    ] {
        assert_eq!(
            storage.get_item(legacy_key).unwrap(),
            None,
            "expected legacy localStorage key `{legacy_key}` to be purged on clear_auth"
        );
    }
    assert_eq!(
        storage.get_item("unrelated_host_session_id").unwrap(),
        Some("keep-me".to_string()),
        "unrelated host localStorage keys must be preserved"
    );
    let _ = storage.remove_item("unrelated_host_session_id");

    // Public API calls requiring auth must fail immediately after `catbird_mls_clear_auth`.
    let dids = js_sys::Array::new();
    dids.push(&"did:plc:bob".into());
    let err = catbird_mls_check_opt_in_status(dids)
        .await
        .expect_err("expected Not authenticated after catbird_mls_clear_auth");
    let msg = catbird_mls_web::wasm_error::js_error_diagnostic(&err);
    assert!(
        msg.contains("Not authenticated"),
        "expected Not authenticated error, got: {msg}"
    );
}

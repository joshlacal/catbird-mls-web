//! Synchronous JS entry points capture session authority before creating a
//! Promise. Internal Rust functions return an already-fenced future, so neither
//! direct package calls nor queued Worker calls can adopt a replacement session.
use js_sys::Array;
use wasm_bindgen::prelude::*;

macro_rules! export_session {
    ($name:ident($($arg:ident: $ty:ty),* $(,)?) -> () = $path:path) => {
        #[wasm_bindgen]
        pub fn $name($($arg: $ty),*) -> js_sys::Promise {
            let operation = $path($($arg),*);
            wasm_bindgen_futures::future_to_promise(async move {
                operation.await.map(|()| JsValue::UNDEFINED)
            })
        }
    };
    ($name:ident($($arg:ident: $ty:ty),* $(,)?) -> $result:ty = $path:path) => {
        #[wasm_bindgen]
        pub fn $name($($arg: $ty),*) -> js_sys::Promise {
            let operation = $path($($arg),*);
            wasm_bindgen_futures::future_to_promise(async move {
                operation.await.map(JsValue::from)
            })
        }
    };
}

export_session!(catbird_mls_get_profiles(dids: Array) -> JsValue = crate::catbird_mls_get_profiles);
export_session!(catbird_mls_search_users(query: String) -> JsValue = crate::catbird_mls_search_users);
export_session!(catbird_mls_check_opt_in_status(dids: Array) -> JsValue = crate::catbird_mls_check_opt_in_status);
export_session!(catbird_mls_prepare_signed_request(
    operation: String,
    request_json: String,
) -> JsValue = crate::browser_transport::catbird_mls_prepare_signed_request);

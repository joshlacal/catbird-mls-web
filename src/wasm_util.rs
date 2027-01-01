//! Shared browser WASM utilities for timers, JS serialization, UUIDv4 parsing, and CSPRNG entropy.

use futures_util::future::{select, Either};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast as _, JsValue};

use catbird_mls::MLSError;

use crate::wasm_client_sync::BoundedHttpError;

/// RAII guard for a scheduled browser `setTimeout` handle.
///
/// Dropping `TimerGuard` cancels the pending timer via `globalThis.clearTimeout`
/// and releases any associated Rust closure.
pub(crate) struct TimerGuard {
    id: JsValue,
    _cb: Option<Closure<dyn FnMut()>>,
}

impl TimerGuard {
    /// Schedules `handler` with `globalThis.setTimeout(handler, timeout_ms)`.
    ///
    /// Returns `None` if `globalThis.setTimeout` is unavailable or throws.
    pub(crate) fn set_timeout(handler: &js_sys::Function, timeout_ms: f64) -> Option<Self> {
        let set_fn = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("setTimeout"))
            .and_then(|v| v.dyn_into::<js_sys::Function>())
            .ok()?;
        let id = set_fn
            .call2(&JsValue::NULL, handler, &JsValue::from_f64(timeout_ms))
            .ok()?;
        Some(Self { id, _cb: None })
    }

    /// Schedules a one-shot Rust closure with `globalThis.setTimeout`.
    ///
    /// Returns `None` if `globalThis.setTimeout` is unavailable or throws.
    fn set_timeout_once(cb: Closure<dyn FnMut()>, timeout_ms: f64) -> Option<Self> {
        let set_fn = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("setTimeout"))
            .and_then(|v| v.dyn_into::<js_sys::Function>())
            .ok()?;
        let id = set_fn
            .call2(
                &JsValue::NULL,
                cb.as_ref().unchecked_ref(),
                &JsValue::from_f64(timeout_ms),
            )
            .ok()?;
        Some(Self { id, _cb: Some(cb) })
    }
}

impl Drop for TimerGuard {
    fn drop(&mut self) {
        if !self.id.is_undefined() {
            if let Ok(clear_fn) =
                js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("clearTimeout"))
                    .and_then(|v| v.dyn_into::<js_sys::Function>())
            {
                let _ = clear_fn.call1(&JsValue::NULL, &self.id);
            }
        }
    }
}

/// Sleeps for `ms` milliseconds using `globalThis.setTimeout`.
///
/// If `globalThis.setTimeout` is unavailable, resolves immediately so callers never hang.
pub(crate) async fn sleep_ms(ms: f64) {
    let mut guard = None;
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        if let Some(timer) = TimerGuard::set_timeout(&resolve, ms) {
            guard = Some(timer);
        } else {
            let _ = resolve.call0(&JsValue::NULL);
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
    drop(guard);
}

/// Race an async browser HTTP future against a worker/window `setTimeout` deadline (`acf_102dce9c`).
///
/// Dropping the losing HTTP future drops `reqwest`'s WASM `AbortGuard` (`AbortController.abort()`)
/// and cancels the `ReadableStreamDefaultReader`; dropping `TimerGuard` calls `clearTimeout`.
/// If `globalThis.setTimeout` is unavailable, awaits `fut` directly so callers never hang.
pub(crate) async fn race_with_timeout<T>(
    fut: impl std::future::Future<Output = Result<T, BoundedHttpError>>,
    timeout_ms: u64,
) -> Result<T, BoundedHttpError> {
    let mut guard = None;
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let r = resolve.clone();
        let cb = Closure::once(move || {
            let _ = r.call0(&JsValue::NULL);
        });
        guard = TimerGuard::set_timeout_once(cb, timeout_ms as f64);
    });
    if guard.is_none() {
        return fut.await;
    }
    let timeout_fut = wasm_bindgen_futures::JsFuture::from(promise);
    let result = match select(std::pin::pin!(fut), std::pin::pin!(timeout_fut)).await {
        Either::Left((res, _)) => res,
        Either::Right((_elapsed, _dropped_http_fut)) => Err(BoundedHttpError::Timeout(timeout_ms)),
    };
    drop(guard);
    result
}

/// Serializes a Rust value to a `JsValue` using `serde_wasm_bindgen`.
pub(crate) fn to_js_val<T: serde::Serialize>(val: &T) -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(val).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Parses an RFC 4122 UUIDv4 string (trimming surrounding whitespace).
pub(crate) fn uuid_v4(value: &str) -> Option<uuid::Uuid> {
    let uuid = uuid::Uuid::parse_str(value.trim()).ok()?;
    (uuid.get_version_num() == 4 && uuid.get_variant() == uuid::Variant::RFC4122).then_some(uuid)
}

/// Parses a client-generated ID that must be a UUIDv4 (`MLSError::InvalidInput` otherwise).
pub(crate) fn require_uuid_v4(raw: &str, field: &str) -> Result<uuid::Uuid, MLSError> {
    uuid_v4(raw).ok_or_else(|| MLSError::invalid_input(format!("{field} must be a UUIDv4")))
}

/// The DID document's `#atproto` repository signing key in the form repository proofs verify with.
/// `None` when the point does not convert, which callers treat as a missing key.
pub(crate) fn repo_signing_key(
    key: &atproto_spaces::tokens::SpaceVerifyingKey,
) -> Option<petrel_crypto::PublicKey> {
    use atproto_spaces::tokens::SpaceVerifyingKey;
    use petrel_crypto::{ATProtoKeyCurve, PublicKey};
    match key {
        SpaceVerifyingKey::P256(vk) => {
            PublicKey::from_sec1(ATProtoKeyCurve::P256, vk.to_sec1_point(true).as_bytes())
        }
        SpaceVerifyingKey::K256(vk) => PublicKey::from_sec1(
            ATProtoKeyCurve::Secp256k1,
            vk.to_sec1_point(true).as_bytes(),
        ),
    }
    .ok()
}

/// Generates a fixed-size cryptographically random byte array via `getrandom`.
pub(crate) fn random_array<const N: usize>() -> Result<[u8; N], MLSError> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out)
        .map_err(|e| MLSError::Cryptography(format!("getrandom failed: {e}")))?;
    Ok(out)
}

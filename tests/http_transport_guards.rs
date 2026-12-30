//! Browser WASM integration tests for HTTP transport security guards:
//! - Opt-in status requests (`catbird_mls_check_opt_in_status`) with DID query encoding,
//!   auth/proxy header forwarding, and pre-fetch unsafe endpoint rejection.
//! - Default HTTPS `:443` endpoint normalization and default redirect refusal.
//! - Bounded response handling (`Content-Length` ceiling, streaming chunk ceiling, and
//!   non-2xx error excerpt truncation).
#![cfg(target_arch = "wasm32")]

use catbird_mls_web::security_policy::{
    endpoints_match, is_safe_public_host, normalize_endpoint, validate_https_endpoint,
    MAX_HTTP_ERROR_EXCERPT_BYTES, MAX_PUBLIC_API_RESPONSE_BYTES,
};
use catbird_mls_web::{
    catbird_mls_check_opt_in_status, catbird_mls_clear_auth, catbird_mls_configure_public_api,
    catbird_mls_set_auth, OptInStatusResult,
};
use js_sys::Array;
use serde::Deserialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[wasm_bindgen(inline_js = r#"
let originalFetch = null;
let capturedRequests = [];
let nextResponseSpec = null;

export function installGuardFetch() {
  if (!originalFetch) {
    originalFetch = globalThis.fetch;
  }
  capturedRequests = [];
  globalThis.fetch = async (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    const headers = [];
    req.headers.forEach((v, k) => headers.push([k, v]));
    capturedRequests.push({
      method: req.method,
      url: req.url,
      headers,
    });
    const spec = nextResponseSpec;
    if (!spec) {
      throw new Error("no mock response spec configured");
    }
    const respHeaders = new Headers();
    for (const [k, v] of (spec.headers || [])) {
      respHeaders.append(k, v);
    }
    let body;
    if (spec.streamChunkSize && spec.streamChunkCount) {
      let sent = 0;
      const chunkSize = spec.streamChunkSize;
      const chunkCount = spec.streamChunkCount;
      body = new ReadableStream({
        pull(controller) {
          if (sent >= chunkCount) {
            controller.close();
            return;
          }
          const chunk = new Uint8Array(chunkSize);
          chunk.fill(0x41);
          controller.enqueue(chunk);
          sent += 1;
        },
      });
    } else if (spec.repeatChar && spec.repeatCount) {
      body = spec.repeatChar.repeat(spec.repeatCount);
    } else {
      body = spec.bodyText || "";
    }
    const resp = new Response(body, { status: spec.status, headers: respHeaders });
    const finalUrl = spec.finalUrl || req.url;
    Object.defineProperty(resp, 'url', { value: finalUrl });
    return resp;
  };
}

export function setGuardResponseSpec(specJson) {
  nextResponseSpec = JSON.parse(specJson);
}

export function takeCapturedRequestsJson() {
  const out = JSON.stringify(capturedRequests);
  capturedRequests = [];
  return out;
}

export function restoreGuardFetch() {
  if (originalFetch) {
    globalThis.fetch = originalFetch;
    originalFetch = null;
  }
  capturedRequests = [];
  nextResponseSpec = null;
}
"#)]
extern "C" {
    fn installGuardFetch();
    fn setGuardResponseSpec(spec_json: &str);
    fn takeCapturedRequestsJson() -> String;
    fn restoreGuardFetch();
}

struct FetchGuard;

impl FetchGuard {
    fn install() -> Self {
        installGuardFetch();
        Self
    }
}

impl Drop for FetchGuard {
    fn drop(&mut self) {
        let _ = catbird_mls_clear_auth();
        restoreGuardFetch();
    }
}

#[derive(Debug, Deserialize)]
struct CapturedRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
}

fn captured_requests() -> Vec<CapturedRequest> {
    serde_json::from_str(&takeCapturedRequestsJson()).expect("parse captured requests")
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn js_string_array(items: &[&str]) -> Array {
    let arr = Array::new();
    for item in items {
        arr.push(&JsValue::from_str(item));
    }
    arr
}

fn js_err_string(err: JsValue) -> String {
    catbird_mls_web::wasm_error::js_error_diagnostic(&err)
}

#[wasm_bindgen_test]
async fn opt_in_status_request_encodes_dids_sends_auth_and_parses_results() {
    let _guard = FetchGuard::install();

    catbird_mls_configure_public_api(
        "https://chat.catbird.blue/".to_string(),
        Some("did:web:chat.catbird.blue".to_string()),
    )
    .expect("configure public api");
    catbird_mls_set_auth("did:plc:alice".to_string(), "test-opt-in-token".to_string())
        .expect("set auth");

    let special_did = "did:web:carol.example:user&x=1#frag%20";
    let body = serde_json::json!({
        "devices": [
            { "did": "did:plc:alice", "deviceId": "dev-1" },
            { "did": special_did, "deviceId": "dev-2" }
        ]
    });
    setGuardResponseSpec(
        &serde_json::json!({
            "status": 200,
            "headers": [["content-type", "application/json"]],
            "bodyText": body.to_string(),
        })
        .to_string(),
    );

    let js_res = catbird_mls_check_opt_in_status(js_string_array(&[
        "did:plc:alice",
        "did:plc:bob",
        special_did,
    ]))
    .await
    .expect("opt-in status request should succeed");

    let results: Vec<OptInStatusResult> =
        serde_wasm_bindgen::from_value(js_res).expect("deserialize OptInStatusResult");
    assert_eq!(
        results,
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
                did: special_did.to_string(),
                opted_in: true,
            },
        ]
    );

    let reqs = captured_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "GET");
    assert!(
        reqs[0]
            .url
            .starts_with("https://chat.catbird.blue/xrpc/blue.catbird.chat.getDevices?dids="),
        "unexpected request URL: {}",
        reqs[0].url
    );
    assert!(
        reqs[0].url.contains("%26")
            && reqs[0].url.contains("%3D")
            && reqs[0].url.contains("%23")
            && reqs[0].url.contains("%25"),
        "expected query-injection characters to be percent-encoded: {}",
        reqs[0].url
    );
    assert_eq!(
        find_header(&reqs[0].headers, "authorization"),
        Some("Bearer test-opt-in-token")
    );
    assert_eq!(
        find_header(&reqs[0].headers, "atproto-proxy"),
        Some("did:web:chat.catbird.blue#atproto_mls")
    );
}

#[wasm_bindgen_test]
async fn opt_in_status_rejects_unsafe_endpoints_before_fetch() {
    let _guard = FetchGuard::install();
    catbird_mls_set_auth("did:plc:alice".to_string(), "secret-token".to_string())
        .expect("set auth");

    for bad in [
        "http://chat.catbird.blue",
        "https://localhost",
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://[::1]",
        "https://user:pass@chat.catbird.blue",
        "https://chat.catbird.blue?injected=1",
        "https://chat.catbird.blue#frag",
    ] {
        catbird_mls_configure_public_api(bad.to_string(), None).expect("configure endpoint");
        let err = catbird_mls_check_opt_in_status(js_string_array(&["did:plc:alice"]))
            .await
            .expect_err(&format!("expected unsafe endpoint `{bad}` to be rejected"));
        let msg = js_err_string(err);
        assert!(
            !msg.is_empty(),
            "expected descriptive error for unsafe endpoint `{bad}`"
        );
    }

    assert!(
        captured_requests().is_empty(),
        "unsafe endpoints must be rejected before issuing any fetch request"
    );
}

#[wasm_bindgen_test]
async fn opt_in_status_handles_normalized_endpoints_and_refuses_redirects() {
    let _guard = FetchGuard::install();
    catbird_mls_set_auth("did:plc:alice".to_string(), "norm-token".to_string()).expect("set auth");

    assert!(is_safe_public_host("chat.catbird.blue"));
    assert!(!is_safe_public_host("127.0.0.1"));
    assert_eq!(
        normalize_endpoint("https://chat.catbird.blue:443/xrpc/blue.catbird.chat.getDevices"),
        "https://chat.catbird.blue/xrpc/blue.catbird.chat.getDevices"
    );
    assert_eq!(
        validate_https_endpoint("https://chat.catbird.blue:443/").unwrap(),
        "https://chat.catbird.blue"
    );
    assert!(endpoints_match(
        "https://chat.catbird.blue:443/xrpc/blue.catbird.chat.getDevices?dids=did%3Aplc%3Aalice",
        "https://chat.catbird.blue/xrpc/blue.catbird.chat.getDevices?dids=did%3Aplc%3Aalice"
    ));

    let ok_body = serde_json::json!({
        "devices": [{ "did": "did:plc:alice", "deviceId": "dev-1" }]
    })
    .to_string();

    // 1. Requested with `:443`, server responds with normalized URL without `:443`.
    catbird_mls_configure_public_api("https://chat.catbird.blue:443/".to_string(), None)
        .expect("configure :443 endpoint");
    setGuardResponseSpec(
        &serde_json::json!({
            "status": 200,
            "headers": [["content-type", "application/json"]],
            "bodyText": ok_body,
            "finalUrl": "https://chat.catbird.blue/xrpc/blue.catbird.chat.getDevices?dids=did%3Aplc%3Aalice",
        })
        .to_string(),
    );
    let res = catbird_mls_check_opt_in_status(js_string_array(&["did:plc:alice"]))
        .await
        .expect("normalized :443 endpoint should succeed");
    let parsed: Vec<OptInStatusResult> = serde_wasm_bindgen::from_value(res).unwrap();
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].opted_in);

    // 2. Requested without `:443`, server responds with `:443`.
    catbird_mls_configure_public_api("https://chat.catbird.blue/".to_string(), None)
        .expect("configure endpoint");
    setGuardResponseSpec(
        &serde_json::json!({
            "status": 200,
            "headers": [["content-type", "application/json"]],
            "bodyText": ok_body,
            "finalUrl": "https://chat.catbird.blue:443/xrpc/blue.catbird.chat.getDevices?dids=did%3Aplc%3Aalice",
        })
        .to_string(),
    );
    let res = catbird_mls_check_opt_in_status(js_string_array(&["did:plc:alice"]))
        .await
        .expect("server :443 response URL should match normalized request");
    let parsed: Vec<OptInStatusResult> = serde_wasm_bindgen::from_value(res).unwrap();
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].opted_in);

    // 3. Redirected to a different host MUST be refused.
    setGuardResponseSpec(
        &serde_json::json!({
            "status": 200,
            "headers": [["content-type", "application/json"]],
            "bodyText": ok_body,
            "finalUrl": "https://evil.example/xrpc/blue.catbird.chat.getDevices?dids=did%3Aplc%3Aalice",
        })
        .to_string(),
    );
    let err = catbird_mls_check_opt_in_status(js_string_array(&["did:plc:alice"]))
        .await
        .expect_err("redirected response must be refused");
    let msg = js_err_string(err);
    assert!(
        msg.contains("redirects are refused"),
        "expected redirect refusal error, got: {msg}"
    );
}

#[wasm_bindgen_test]
async fn opt_in_status_enforces_bounded_response_ceilings() {
    let _guard = FetchGuard::install();
    catbird_mls_configure_public_api("https://chat.catbird.blue/".to_string(), None)
        .expect("configure endpoint");
    catbird_mls_set_auth("did:plc:alice".to_string(), "bound-token".to_string()).expect("set auth");

    // 1. 2xx response rejected via Content-Length > MAX_PUBLIC_API_RESPONSE_BYTES.
    setGuardResponseSpec(
        &serde_json::json!({
            "status": 200,
            "headers": [
                ["content-type", "application/json"],
                ["content-length", (MAX_PUBLIC_API_RESPONSE_BYTES + 1).to_string()],
            ],
            "bodyText": "{}",
        })
        .to_string(),
    );
    let err = catbird_mls_check_opt_in_status(js_string_array(&["did:plc:alice"]))
        .await
        .expect_err("oversized Content-Length must be rejected");
    let msg = js_err_string(err);
    assert!(
        msg.contains("streaming ceiling"),
        "expected streaming ceiling error for Content-Length, got: {msg}"
    );

    // 2. 2xx streamed response without Content-Length rejected once chunks exceed 2 MiB.
    setGuardResponseSpec(
        &serde_json::json!({
            "status": 200,
            "headers": [["content-type", "application/json"]],
            "streamChunkSize": 65536,
            "streamChunkCount": 33,
        })
        .to_string(),
    );
    let err = catbird_mls_check_opt_in_status(js_string_array(&["did:plc:alice"]))
        .await
        .expect_err("oversized streamed body must be rejected");
    let msg = js_err_string(err);
    assert!(
        msg.contains("streaming ceiling"),
        "expected streaming ceiling error for streamed body, got: {msg}"
    );

    // 3. Non-2xx error body larger than MAX_HTTP_ERROR_EXCERPT_BYTES is truncated.
    setGuardResponseSpec(
        &serde_json::json!({
            "status": 500,
            "headers": [["content-type", "text/plain"]],
            "repeatChar": "E",
            "repeatCount": MAX_HTTP_ERROR_EXCERPT_BYTES + 32_768,
        })
        .to_string(),
    );
    let err = catbird_mls_check_opt_in_status(js_string_array(&["did:plc:alice"]))
        .await
        .expect_err("HTTP 500 must fail");
    let msg = js_err_string(err);
    assert!(
        msg.contains("check_opt_in_status failed (500): "),
        "expected HTTP 500 status in error, got prefix: {}",
        &msg[..msg.len().min(80)]
    );
    assert!(
        msg.len() <= MAX_HTTP_ERROR_EXCERPT_BYTES + 128,
        "expected non-2xx error body to be truncated to {MAX_HTTP_ERROR_EXCERPT_BYTES} bytes, got total msg len {}",
        msg.len()
    );
}

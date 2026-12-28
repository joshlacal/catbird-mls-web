//! Dedicated-worker browser integration tests for `WasmMlsClient` exported
//! `setPlatformChangeObserver`, `setWitnessEndpoint`, and `crossCheckWitness`
//! methods over real encrypted OPFS (`sqlite3mc` + `opfs-sahpool`).
#![cfg(target_arch = "wasm32")]

use std::cell::RefCell;
use std::rc::Rc;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use catbird_mls::client::witness::{WitnessCrossCheckReport, MAX_WITNESS_RESPONSE_BYTES};
use catbird_mls::storage::driver_wasm::{WasmAccountDb, WasmSqlBackend as _};
use catbird_mls_web::{SqliteConn, WasmMlsClient};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[wasm_bindgen(inline_js = r#"
let originalFetch;
let state = null;

export function installWitnessFetch() {
  originalFetch = globalThis.fetch;
  state = {
    mode: 'json',
    status: 200,
    body: '{}',
    contentLength: null,
    streamChunkSize: 65536,
    streamTotalChunks: 0,
    streamChunksPulled: 0,
    urls: [],
  };

  globalThis.fetch = async (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    state.urls.push(req.url);

    if (state.mode === 'network_error') {
      throw new TypeError('witness endpoint unreachable');
    }

    if (state.mode === 'oversized_stream') {
      state.streamChunksPulled = 0;
      const chunkSize = state.streamChunkSize;
      const totalChunks = state.streamTotalChunks;
      const stream = new ReadableStream({
        pull(controller) {
          if (state.streamChunksPulled >= totalChunks) {
            controller.close();
            return;
          }
          state.streamChunksPulled += 1;
          const chunk = new Uint8Array(chunkSize);
          chunk.fill(0x61); // 'a'
          controller.enqueue(chunk);
        },
      });
      const resp = new Response(stream, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
      Object.defineProperty(resp, 'url', { value: req.url });
      return resp;
    }

    const headers = new Headers({ 'content-type': 'application/json' });
    if (state.contentLength !== null) {
      headers.set('content-length', String(state.contentLength));
    }
    const resp = new Response(state.body, { status: state.status, headers });
    Object.defineProperty(resp, 'url', { value: req.url });
    return resp;
  };
}

export function setWitnessJsonResponse(status, bodyJson) {
  state.mode = 'json';
  state.status = status;
  state.body = bodyJson;
  state.contentLength = null;
}

export function setWitnessRawResponse(status, rawBody, contentLength) {
  state.mode = 'json';
  state.status = status;
  state.body = rawBody;
  state.contentLength = contentLength === undefined ? null : contentLength;
}

export function setWitnessNetworkError() {
  state.mode = 'network_error';
}

export function setWitnessOversizedStream(chunkSize, totalChunks) {
  state.mode = 'oversized_stream';
  state.streamChunkSize = chunkSize;
  state.streamTotalChunks = totalChunks;
  state.streamChunksPulled = 0;
}

export function witnessFetchUrlsJson() {
  return JSON.stringify(state.urls);
}

export function clearWitnessFetchUrls() {
  state.urls = [];
}

export function witnessStreamChunksPulled() {
  return state.streamChunksPulled;
}

export function restoreWitnessFetch() {
  if (originalFetch) {
    globalThis.fetch = originalFetch;
    originalFetch = undefined;
  }
}
"#)]
extern "C" {
    fn installWitnessFetch();
    fn setWitnessJsonResponse(status: u16, body_json: &str);
    fn setWitnessRawResponse(status: u16, raw_body: &str, content_length: Option<u32>);
    fn setWitnessNetworkError();
    fn setWitnessOversizedStream(chunk_size: u32, total_chunks: u32);
    fn witnessFetchUrlsJson() -> String;
    fn clearWitnessFetchUrls();
    fn witnessStreamChunksPulled() -> u32;
    fn restoreWitnessFetch();
}

struct RestoreFetch;
impl Drop for RestoreFetch {
    fn drop(&mut self) {
        restoreWitnessFetch();
    }
}

fn fetched_urls() -> Vec<String> {
    serde_json::from_str(&witnessFetchUrlsJson()).unwrap()
}

fn db_path_for(did: &str, device_id: &str) -> String {
    format!(
        "catbird-mls/witness-test-{}-{device_id}.db",
        hex::encode(Sha256::digest(did.as_bytes()))
    )
}

async fn open_client(did: &str, device_id: &str) -> WasmMlsClient {
    let db_path = db_path_for(did, device_id);
    WasmMlsClient::open_with_db_path_async(
        did.into(),
        device_id.into(),
        "did:web:ds.catbird.test".into(),
        "https://ds.catbird.test".into(),
        "https://pds.catbird.test".into(),
        "cd".repeat(32),
        &db_path,
    )
    .await
    .unwrap()
}

fn seed_authorized_device_keys(did: &str, device_id: &str, target_did: &str, entries: Value) {
    let db = WasmAccountDb::new(Rc::new(
        SqliteConn::open(&db_path_for(did, device_id), &"cd".repeat(32)).unwrap(),
    ));
    db.write_tx(|tx| {
        tx.put_account_meta(
            &format!("authorized_device_keys:{target_did}"),
            &entries.to_string(),
            1,
        )
    })
    .unwrap();
}

fn assert_catmos_report_shape(
    raw: &JsValue,
    expected_available: bool,
    expected_anomalies: bool,
) -> WitnessCrossCheckReport {
    assert_eq!(
        js_sys::Reflect::get(raw, &JsValue::from_str("witness_available"))
            .unwrap()
            .as_bool(),
        Some(expected_available),
        "Catmos worker expects snake_case `witness_available` boolean"
    );
    assert_eq!(
        js_sys::Reflect::get(raw, &JsValue::from_str("anomalies_detected"))
            .unwrap()
            .as_bool(),
        Some(expected_anomalies),
        "Catmos worker expects snake_case `anomalies_detected` boolean"
    );
    for field in [
        "missing_from_pds_devices",
        "divergent_device_keys",
        "recorded_anomalies",
    ] {
        let val = js_sys::Reflect::get(raw, &JsValue::from_str(field)).unwrap();
        assert!(
            js_sys::Array::is_array(&val),
            "Catmos worker expects `{field}` to be a JS Array"
        );
    }
    serde_wasm_bindgen::from_value(raw.clone()).unwrap()
}

#[wasm_bindgen_test]
async fn witness_unavailable_and_oversized_endpoints_degrade_safely() {
    installWitnessFetch();
    let _restore = RestoreFetch;

    let did = "did:plc:witnessunavailableaaaaaa";
    let device_id = "00000000-0000-4000-8000-00000000f001";
    let mut client = open_client(did, device_id).await;

    let events: Rc<RefCell<Vec<Value>>> = Rc::new(RefCell::new(Vec::new()));
    let events_cb = Rc::clone(&events);
    let observer = Closure::<dyn FnMut(JsValue)>::new(move |payload: JsValue| {
        let json_str = js_sys::JSON::stringify(&payload)
            .unwrap()
            .as_string()
            .unwrap();
        events_cb
            .borrow_mut()
            .push(serde_json::from_str(&json_str).unwrap());
    });
    client.set_platform_change_observer(Some(
        observer
            .as_ref()
            .unchecked_ref::<js_sys::Function>()
            .clone(),
    ));

    // 1. Unset endpoint degrades safely without issuing an HTTP request.
    let raw = client.cross_check_witness(None, None).await.unwrap();
    let report = assert_catmos_report_shape(&raw, false, false);
    assert!(report.missing_from_pds_devices.is_empty());
    assert!(report.divergent_device_keys.is_empty());
    assert!(report.recorded_anomalies.is_empty());
    assert!(fetched_urls().is_empty());

    // 2. Non-HTTPS non-localhost endpoint is rejected by setWitnessEndpoint and degrades safely
    // when passed via endpointOverride.
    assert!(client
        .set_witness_endpoint(Some("http://evil.example.com".into()))
        .is_err());
    let raw = client
        .cross_check_witness(None, Some("http://evil.example.com".into()))
        .await
        .unwrap();
    assert_catmos_report_shape(&raw, false, false);
    assert!(fetched_urls().is_empty());

    // Configure a valid witness endpoint.
    client
        .set_witness_endpoint(Some("https://witness.catbird.test".into()))
        .unwrap();

    // 3. HTTP 503 unavailable endpoint degrades safely.
    setWitnessJsonResponse(503, r#"{"error":"unavailable"}"#);
    let raw = client.cross_check_witness(None, None).await.unwrap();
    assert_catmos_report_shape(&raw, false, false);
    assert_eq!(
        fetched_urls(),
        vec![
            "https://witness.catbird.test/witness/v1/actor?did=did%3Aplc%3Awitnessunavailableaaaaaa"
                .to_string()
        ]
    );

    // 4. Network error degrades safely.
    clearWitnessFetchUrls();
    setWitnessNetworkError();
    let raw = client.cross_check_witness(None, None).await.unwrap();
    assert_catmos_report_shape(&raw, false, false);
    assert_eq!(fetched_urls().len(), 1);

    // 5. Malformed JSON degrades safely.
    setWitnessRawResponse(200, "not-valid-json", None);
    let raw = client.cross_check_witness(None, None).await.unwrap();
    assert_catmos_report_shape(&raw, false, false);

    // 6. Content-Length exceeding MAX_WITNESS_RESPONSE_BYTES is rejected by send_bounded_http.
    setWitnessRawResponse(200, "{}", Some((MAX_WITNESS_RESPONSE_BYTES + 1) as u32));
    let raw = client.cross_check_witness(None, None).await.unwrap();
    assert_catmos_report_shape(&raw, false, false);

    // 7. Chunked stream exceeding MAX_WITNESS_RESPONSE_BYTES without Content-Length is bounded
    // while streaming by send_bounded_http (does not drain the entire stream).
    let chunk_size: u32 = 64 * 1024;
    let total_chunks: u32 = 20; // 1.25 MiB > 512 KiB cap
    setWitnessOversizedStream(chunk_size, total_chunks);
    let raw = client.cross_check_witness(None, None).await.unwrap();
    assert_catmos_report_shape(&raw, false, false);
    assert!(
        witnessStreamChunksPulled() < total_chunks,
        "send_bounded_http must stop reading once MAX_WITNESS_RESPONSE_BYTES is exceeded (pulled {} of {total_chunks} chunks)",
        witnessStreamChunksPulled()
    );

    // 8. Clearing the witness endpoint restores unset behavior with no network call.
    clearWitnessFetchUrls();
    client.set_witness_endpoint(None).unwrap();
    let raw = client.cross_check_witness(None, None).await.unwrap();
    assert_catmos_report_shape(&raw, false, false);
    assert!(fetched_urls().is_empty());

    assert!(
        events.borrow().is_empty(),
        "unavailable or oversized witness responses must not emit observer events"
    );

    client.set_platform_change_observer(None);
    client.close();
}

#[wasm_bindgen_test]
async fn witness_valid_responses_and_observer_delivery_with_callback_removal() {
    installWitnessFetch();
    let _restore = RestoreFetch;

    let own_did = "did:plc:witnessvalidaaaaaaaaaaaa";
    let peer_did = "did:plc:witnesspeeraaaaaaaaaaaaa";
    let peer_did_after_detach = "did:plc:witnesspeerbbbbbbbbbbbbb";
    let device_id = "00000000-0000-4000-8000-00000000f002";

    // Initialize OPFS schema, then seed verified PDS authorized_device_keys:{own_did}.
    let init_client = open_client(own_did, device_id).await;
    drop(init_client);

    let known_pk = [0x11u8; 32];
    let divergent_pk = [0x22u8; 32];
    let rogue_pk = [0x33u8; 32];
    seed_authorized_device_keys(
        own_did,
        device_id,
        own_did,
        json!([
            {
                "deviceId": "dev-known",
                "signaturePublicKey": STANDARD.encode(known_pk),
            }
        ]),
    );

    let mut client = open_client(own_did, device_id).await;

    let events: Rc<RefCell<Vec<Value>>> = Rc::new(RefCell::new(Vec::new()));
    let events_cb = Rc::clone(&events);
    let observer = Closure::<dyn FnMut(JsValue)>::new(move |payload: JsValue| {
        let json_str = js_sys::JSON::stringify(&payload)
            .unwrap()
            .as_string()
            .unwrap();
        events_cb
            .borrow_mut()
            .push(serde_json::from_str(&json_str).unwrap());
    });
    client.set_platform_change_observer(Some(
        observer
            .as_ref()
            .unchecked_ref::<js_sys::Function>()
            .clone(),
    ));
    client
        .set_witness_endpoint(Some("https://witness.catbird.test".into()))
        .unwrap();

    // 1. Valid clean witness response matches PDS keys and emits no observer events.
    let clean_snapshot = json!({
        "did": own_did,
        "devices": [
            {
                "rkey": "dev-known",
                "mlsSignaturePublicKey": STANDARD.encode(known_pk),
                "revoked": false,
            }
        ],
        "anomalies": []
    });
    setWitnessJsonResponse(200, &clean_snapshot.to_string());
    let raw = client.cross_check_witness(None, None).await.unwrap();
    let report = assert_catmos_report_shape(&raw, true, false);
    assert!(report.missing_from_pds_devices.is_empty());
    assert!(report.divergent_device_keys.is_empty());
    assert!(report.recorded_anomalies.is_empty());
    assert!(events.borrow().is_empty());

    // 2. Valid anomalous own-DID response surfaces missing, divergent, and recorded anomalies
    // and delivers UnrecognizedOwnDeviceDetected observer events.
    let anomalous_own_snapshot = json!({
        "did": own_did,
        "devices": [
            {
                "rkey": "dev-known",
                "mlsSignaturePublicKey": STANDARD.encode(divergent_pk),
                "revoked": false,
            },
            {
                "rkey": "dev-rogue",
                "mlsSignaturePublicKey": STANDARD.encode(rogue_pk),
                "revoked": false,
            }
        ],
        "anomalies": [
            {
                "kind": "split_view",
                "detail": "device omitted from PDS"
            }
        ]
    });
    setWitnessJsonResponse(200, &anomalous_own_snapshot.to_string());
    let raw = client.cross_check_witness(None, None).await.unwrap();
    let report = assert_catmos_report_shape(&raw, true, true);
    assert_eq!(report.missing_from_pds_devices, vec!["dev-rogue"]);
    assert_eq!(report.divergent_device_keys, vec!["dev-known"]);
    assert_eq!(report.recorded_anomalies, vec!["split_view"]);
    assert_eq!(
        *events.borrow(),
        vec![
            json!({
                "UnrecognizedOwnDeviceDetected": {
                    "device_id": "dev-rogue",
                    "status": "witness_only",
                }
            }),
            json!({
                "UnrecognizedOwnDeviceDetected": {
                    "device_id": "dev-known",
                    "status": "witness_divergent",
                }
            }),
        ]
    );

    // Repeating the same own-DID cross-check deduplicates already-reported unrecognized devices.
    let raw_repeat = client.cross_check_witness(None, None).await.unwrap();
    assert_catmos_report_shape(&raw_repeat, true, true);
    assert_eq!(events.borrow().len(), 2);

    // 3. Valid anomalous peer-DID response with endpointOverride uses the override URL and emits
    // PeerIdentityKeyChanged.
    clearWitnessFetchUrls();
    let anomalous_peer_snapshot = json!({
        "did": peer_did,
        "devices": [],
        "anomalies": [
            {
                "kind": "rev_rollback",
                "detail": "peer repository rolled back"
            }
        ]
    });
    setWitnessJsonResponse(200, &anomalous_peer_snapshot.to_string());
    let raw_peer = client
        .cross_check_witness(
            Some(peer_did.into()),
            Some("https://override.witness.test".into()),
        )
        .await
        .unwrap();
    let peer_report = assert_catmos_report_shape(&raw_peer, true, true);
    assert_eq!(peer_report.recorded_anomalies, vec!["rev_rollback"]);
    assert_eq!(
        fetched_urls(),
        vec![
            "https://override.witness.test/witness/v1/actor?did=did%3Aplc%3Awitnesspeeraaaaaaaaaaaaa"
                .to_string()
        ]
    );
    assert_eq!(
        events.borrow().last(),
        Some(&json!({
            "PeerIdentityKeyChanged": {
                "peer_did": peer_did,
            }
        }))
    );

    // 4. Removing the observer callback stops further event delivery.
    let count_before_removal = events.borrow().len();
    client.set_platform_change_observer(None);

    let after_detach_snapshot = json!({
        "did": peer_did_after_detach,
        "devices": [],
        "anomalies": [
            {
                "kind": "split_view",
                "detail": "detected after callback removal"
            }
        ]
    });
    setWitnessJsonResponse(200, &after_detach_snapshot.to_string());
    let raw_after_detach = client
        .cross_check_witness(Some(peer_did_after_detach.into()), None)
        .await
        .unwrap();
    let after_detach_report = assert_catmos_report_shape(&raw_after_detach, true, true);
    assert_eq!(after_detach_report.recorded_anomalies, vec!["split_view"]);
    assert_eq!(
        events.borrow().len(),
        count_before_removal,
        "removed observer callback must not be invoked after setPlatformChangeObserver(null)"
    );

    client.close();
}

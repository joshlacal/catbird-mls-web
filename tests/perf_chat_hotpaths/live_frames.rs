//! Exercise the public browser entry with the two-map wire format used by the
//! native round2_spaces_and_wire_protocol tests and by the delivery service.

use super::*;
use catbird_mls_web::WasmMlsClient;
use js_sys::Uint8Array;
use petrel_core::subscription::{encode_frame, FrameHeader, SubscriptionFrame};

fn message(tag: &str, object: Value) -> Vec<u8> {
    let payload = petrel_core::from_json(&serde_json::to_vec(&object).unwrap()).unwrap();
    encode_frame(&SubscriptionFrame::Message {
        header: FrameHeader::message(tag),
        message_type: tag.into(),
        payload,
        sequence: None,
    })
    .unwrap()
}

fn envelope(payload: Value) -> Value {
    json!({
        "previousCursor": "test-snapshot",
        "cursor": "test-cursor",
        "createdAt": "2026-12-06T18:00:00.000Z",
        "payload": payload
    })
}

async fn ingest(client: &WasmMlsClient, bytes: &[u8]) -> Value {
    serde_wasm_bindgen::from_value(
        client
            .ingest_live_event_frame(Uint8Array::from(bytes))
            .await
            .unwrap(),
    )
    .unwrap()
}

#[wasm_bindgen_test]
async fn binary_controls_keep_json_outcomes_without_network_io() {
    let _guard = install_perf_ds();
    let client = open_client(&fresh_plc_did("stream"), BOB_DEVICE).await;
    resetPerfCounts();
    let typing = json!({
        "typingId": uuid::Uuid::new_v4().to_string(),
        "conversationId": uuid::Uuid::new_v4().to_string(),
        "actorDeviceId": ALICE_DEVICE,
        "actorDid": fresh_plc_did("sender"),
        "isTyping": true,
        "expiresAt": "2026-12-06T18:00:08.000Z",
    });
    let frame = message("#typingEvent", typing.clone());
    let mut text_event = typing;
    text_event["$type"] = json!("blue.catbird.chat.defs#typingEvent");
    let text = text_event.to_string();
    let expected: Value =
        serde_wasm_bindgen::from_value(client.ingest_live_event(text.clone()).await.unwrap())
            .unwrap();
    assert_eq!(expected["typingSenderDid"], text_event["actorDid"]);
    assert_eq!(ingest(&client, &frame).await, expected);
    assert_eq!(ingest(&client, text.as_bytes()).await, expected);

    let watermark = message(
        "#eventEnvelope",
        envelope(json!({
            "$type": "#watermarkEvent",
            "issuedAt": "2026-12-06T18:00:00.000Z"
        })),
    );
    let result = ingest(&client, &watermark).await;
    assert_eq!(result["eventType"], "blue.catbird.chat.defs#watermarkEvent");
    assert_eq!(result["applied"], 0);
    for ignored in [
        encode_frame(&SubscriptionFrame::UnknownOperation { op: 5 }).unwrap(),
        message("#info", json!({})),
    ] {
        assert_eq!(ingest(&client, &ignored).await["applied"], 0);
    }
    assert_eq!(
        serde_json::from_str::<Value>(&getPerfCountsJson()).unwrap(),
        json!({})
    );
}

#[wasm_bindgen_test]
async fn stream_errors_are_typed_and_size_limits_apply_before_delivery() {
    let _guard = install_perf_ds();
    let client = open_client(&fresh_plc_did("stream"), BOB_DEVICE).await;
    let error = encode_frame(&SubscriptionFrame::Error {
        error: "CursorExpired".into(),
        message: Some("fixture detail".into()),
    })
    .unwrap();
    resetPerfCounts();
    let rejected = client
        .ingest_live_event_frame(Uint8Array::from(error.as_slice()))
        .await
        .unwrap_err();
    let problem: Value = serde_wasm_bindgen::from_value(rejected).unwrap();
    assert_eq!(problem["code"], "SubscriptionStreamError");
    assert_eq!(problem["retryable"], true);
    assert!(!problem.to_string().contains("fixture detail"));

    let mut trailing = message("#typingEvent", json!({}));
    trailing.push(0);
    let expanded = message(
        "#eventEnvelope",
        envelope(json!({
            "$type": "#watermarkEvent", "extra": {"$bytes": STANDARD.encode(vec![7; 51_000])}
        })),
    );
    assert!(expanded.len() < 64 * 1024);
    for invalid in [
        vec![],
        vec![0],
        vec![0; 64 * 1024 + 1],
        trailing,
        expanded,
        message("#eventEnvelope", json!({})),
        message("#unexpected", json!({})),
    ] {
        let err = client
            .ingest_live_event_frame(Uint8Array::from(invalid.as_slice()))
            .await
            .unwrap_err();
        let detail: Value = serde_wasm_bindgen::from_value(err).unwrap();
        assert_eq!(detail["code"], "InvalidLiveEventFrame");
    }
    assert_eq!(
        serde_json::from_str::<Value>(&getPerfCountsJson()).unwrap(),
        json!({})
    );
}

#[wasm_bindgen_test]
async fn binary_inline_message_then_room_change_uses_existing_entry_pipeline() {
    let _guard = install_perf_ds();
    let author = fresh_plc_did("author");
    let reader = fresh_plc_did("reader");
    enroll(&author, ALICE_DEVICE).await;
    enroll(&reader, BOB_DEVICE).await;
    let cid = uuid::Uuid::new_v4().to_string();
    seed_one_group(
        &author,
        &account_db(&author),
        &reader,
        &account_db(&reader),
        &cid,
        "Live room",
    );
    let alice = open_client(&author, ALICE_DEVICE).await;
    let bob = open_client(&reader, BOB_DEVICE).await;
    for (i, text) in ["warmup", "binary push", "room update"].iter().enumerate() {
        alice
            .send_message(
                cid.clone(),
                uuid::Uuid::new_v4().to_string(),
                (*text).into(),
            )
            .await
            .unwrap();
        resetPerfCounts();
        if i == 0 {
            assert_eq!(bob.sync().await.unwrap(), 1);
        } else if i == 1 {
            let mut entry: Value = serde_json::from_str(&getLatestEntryJson(&cid)).unwrap();
            // Mirror the native test. The service encodes these fields as DAG-CBOR bytes,
            // including a 64-byte signature and 32-byte hashes that need base64 padding.
            for path in [
                "/signedRequest/signature",
                "/signedRequest/body/prior/groupId",
                "/signedRequest/body/prior/groupContextHash",
                "/signedRequest/body/prior/confirmationTag",
                "/signedRequest/body/aad/archiveCommitment",
                "/signedRequest/body/applicationMessage/bytes",
                "/signedRequest/body/applicationMessage/sha256",
            ] {
                if let Some(value) = entry.pointer_mut(path) {
                    if let Some(text) = value.as_str() {
                        *value = json!({"$bytes":text});
                    }
                }
            }
            assert!(entry["signedRequest"]["signature"]["$bytes"].is_string());
            let frame = message(
                "blue.catbird.chat.defs#eventEnvelope",
                envelope(json!({
                    "$type":"blue.catbird.chat.defs#messageAvailableEvent",
                    "conversationId": cid,
                    "seq": entry["seq"],
                    "entry": entry,
                })),
            );
            let outcome = ingest(&bob, &frame).await;
            assert_eq!(outcome["applied"], 1);
            assert_eq!(outcome["usedInlineEntry"], true);
            assert_eq!(ingest(&bob, &frame).await["applied"], 0);
            assert_eq!(
                serde_json::from_str::<Value>(&getPerfCountsJson()).unwrap(),
                json!({})
            );
        } else {
            let frame = message(
                "#eventEnvelope",
                envelope(json!({
                    "$type":"#conversationChangedEvent", "conversationId":cid
                })),
            );
            let result = ingest(&bob, &frame).await;
            assert_eq!(
                result["eventType"],
                "blue.catbird.chat.defs#conversationChangedEvent"
            );
            assert_eq!(result["applied"], 1);
            let stats: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
            assert_eq!(stats["blue.catbird.chat.getEntries"], 1);
            assert!(stats.get("blue.catbird.chat.getConversations").is_none());
        }
    }
    let mut rows: Vec<catbird_mls::storage::MessageRow> =
        serde_wasm_bindgen::from_value(bob.list_messages(cid, None, 10).unwrap()).unwrap();
    rows.sort_by_key(|row| row.seq);
    assert_eq!(rows.len(), 3);
    for (row, expected) in rows.iter().zip(["warmup", "binary push", "room update"]) {
        let text: Value = serde_json::from_str(&row.plaintext_json).unwrap();
        assert_eq!(text["text"], expected);
    }
}

#[wasm_bindgen_test]
async fn new_room_frame_runs_discovery_instead_of_a_local_room_read() {
    let _guard = install_perf_ds();
    let account = fresh_plc_did("pending");
    enroll(&account, BOB_DEVICE).await;
    let client = open_client(&account, BOB_DEVICE).await;
    let cid = uuid::Uuid::new_v4().to_string();
    let notice = message(
        "#eventEnvelope",
        envelope(json!({
            "$type": "blue.catbird.chat.defs#conversationChangedEvent",
            "conversationId": cid
        })),
    );
    resetPerfCounts();
    let result = ingest(&client, &notice).await;
    assert_eq!(result["conversationId"], cid);
    assert_eq!(result["applied"], 0);
    let counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert!(
        counts["blue.catbird.chat.getConversations"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(counts["blue.catbird.chat.getPendingWelcomes"], 1);
    assert!(counts.get("blue.catbird.chat.getEntries").is_none());
}

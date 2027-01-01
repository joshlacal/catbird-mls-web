//! Wave 3 (Partridge v2 `O(1)` Channel Archives) + Wave 4 (`OD-1C` Server-Side Delegation-Token
//! Client Engine) Browser WASM Verification Suite (`Tasks W3-1`, `W3-3`, `W4-2`).

#![cfg(target_arch = "wasm32")]
#![forbid(unsafe_code)]

use catbird_mls::client::channel_archive::{
    ChannelHistoryVisibilityDto, PartridgeV2GoldenVectorReport,
};
use catbird_mls::workspaces::{
    ChannelAuthOutageState, ChannelDelegationLeaseRecord, DelegationRefreshSlotAcquisition,
    OD1C_PROACTIVE_LEASE_TTL_MS, OD1C_STALE_ALLOW_GRACE_MS,
};
use catbird_mls_web::{
    channel_space_group_did_js, compute_channel_auth_outage_state_js, delegation_token_audience_js,
    evaluate_delegation_refresh_slot_js, is_legacy_pds_spaces_unsupported_js,
    should_clear_shard_records_on_voluntary_leave_js,
    strip_static_invite_secret_from_channel_record_json_js, verify_partridge_v2_golden_vectors_js,
    SqliteConn, WasmMlsClient,
};
use serde_json::{json, Value};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

/// Canonical Wave 3 cross-language golden vectors from sibling `labyrinth` repo.
const PARTRIDGE_V2_VECTORS_JSON: &str =
    include_str!("../../labyrinth/vectors/partridge_v2_channel_eras.json");

fn open_test_client(did: &str, device_id: &str) -> WasmMlsClient {
    WasmMlsClient::open_in_memory_for_test(
        did.to_owned(),
        device_id.to_owned(),
        "did:web:chat.example".to_owned(),
        "https://chat.example".to_owned(),
        "https://pds.example".to_owned(),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
    )
    .expect("open in-memory WasmMlsClient")
}

// ═══════════════════════════════════════════════════════════════════════════
// Wave 3: Partridge v2 Cross-Language Golden Vectors (WASM32)
// ═══════════════════════════════════════════════════════════════════════════

#[wasm_bindgen_test]
fn wasm_partridge_v2_golden_vectors_pass_and_reject_tamper() {
    let report_js = verify_partridge_v2_golden_vectors_js(PARTRIDGE_V2_VECTORS_JSON.to_owned())
        .expect("canonical labyrinth/vectors/partridge_v2_channel_eras.json must verify in WASM");
    let report: PartridgeV2GoldenVectorReport =
        serde_wasm_bindgen::from_value(report_js).expect("decode golden vector report");
    assert!(report.schema_version >= 1);
    assert!(report.checks_passed >= 10);
    assert!(report
        .era0_space_uri
        .contains("blue.catbird.partridge.conversation/11111111-2222-4333-8444-555555555555-3-0"));
    assert_eq!(report.mode_a_mek_id_hex, "222c0b702618261be07281a4");
    assert_eq!(report.mode_b_mek_id_hex, "88d4294f829dbff63288b9ea");
    assert_eq!(report.selected_witnesses.len(), 2);

    // Non-vacuity: tampering with any hex byte in the golden vectors MUST fail closed in WASM.
    let mut tampered: Value =
        serde_json::from_str(PARTRIDGE_V2_VECTORS_JSON).expect("parse golden JSON");
    let root = tampered
        .pointer("/era0/eraRootHex")
        .and_then(Value::as_str)
        .expect("golden JSON must contain /era0/eraRootHex")
        .to_owned();
    let flipped = if let Some(rest) = root.strip_prefix('0') {
        format!("f{rest}")
    } else {
        format!("0{}", &root[1..])
    };
    *tampered
        .pointer_mut("/era0/eraRootHex")
        .expect("mutable /era0/eraRootHex") = Value::String(flipped);
    let tampered_json = serde_json::to_string(&tampered).expect("serialize tampered JSON");
    let err = verify_partridge_v2_golden_vectors_js(tampered_json)
        .expect_err("tampered Partridge v2 golden vectors MUST fail verification in WASM");
    let msg = catbird_mls_web::wasm_error::js_error_diagnostic(&err);
    assert!(!msg.is_empty(), "tamper error must carry diagnostic text");
}

#[wasm_bindgen_test]
fn wasm_voluntary_leave_never_clears_channel_shard_records() {
    assert!(
        !should_clear_shard_records_on_voluntary_leave_js("channel".into()),
        "voluntary leave MUST NOT call clearRecords on channel shards"
    );
    assert!(should_clear_shard_records_on_voluntary_leave_js(
        "direct".into()
    ));
    assert!(should_clear_shard_records_on_voluntary_leave_js(
        "group".into()
    ));
}

#[wasm_bindgen_test]
fn wasm_channel_history_visibility_and_indexer_config_roundtrip() {
    let client = open_test_client(
        "did:plc:alicew34test000000000001",
        "11111111-1111-4111-8111-111111111111",
    );
    let cid = "22222222-2222-4222-8222-222222222222";

    // A channel whose visibility is unknown must never share history from before a join.
    let default_vis: ChannelHistoryVisibilityDto = serde_wasm_bindgen::from_value(
        client
            .get_channel_history_visibility(cid.to_owned())
            .expect("default visibility"),
    )
    .expect("decode default visibility");
    assert_eq!(default_vis, ChannelHistoryVisibilityDto::FromJoin);

    // Rolling 30 days round-trip.
    let rolling = ChannelHistoryVisibilityDto::RollingDays { rolling_days: 30 };
    client
        .set_channel_history_visibility(
            cid.to_owned(),
            serde_wasm_bindgen::to_value(&rolling).expect("serialize rolling"),
        )
        .expect("set rolling visibility");
    let loaded_rolling: ChannelHistoryVisibilityDto = serde_wasm_bindgen::from_value(
        client
            .get_channel_history_visibility(cid.to_owned())
            .expect("get rolling visibility"),
    )
    .expect("decode rolling visibility");
    assert_eq!(loaded_rolling, rolling);

    // FromJoin round-trip.
    let from_join = ChannelHistoryVisibilityDto::FromJoin;
    client
        .set_channel_history_visibility(
            cid.to_owned(),
            serde_wasm_bindgen::to_value(&from_join).expect("serialize fromJoin"),
        )
        .expect("set fromJoin visibility");
    let loaded_fj: ChannelHistoryVisibilityDto = serde_wasm_bindgen::from_value(
        client
            .get_channel_history_visibility(cid.to_owned())
            .expect("get fromJoin visibility"),
    )
    .expect("decode fromJoin visibility");
    assert_eq!(loaded_fj, from_join);

    // Archive Indexer config + known writers round-trip.
    client
        .set_channel_archive_indexer_config(
            cid.to_owned(),
            Some("did:web:archive.example".to_owned()),
            Some("https://archive.example".to_owned()),
        )
        .expect("set indexer config");
    let cfg: catbird_mls::client::channel_archive::ChannelArchiveIndexerConfig =
        serde_wasm_bindgen::from_value(
            client
                .get_channel_archive_indexer_config(cid.to_owned())
                .expect("get indexer config"),
        )
        .expect("decode indexer config");
    assert_eq!(
        cfg.archive_indexer_did.as_deref(),
        Some("did:web:archive.example")
    );
    assert_eq!(
        cfg.archive_indexer_endpoint.as_deref(),
        Some("https://archive.example")
    );

    client
        .record_channel_known_writer(
            cid.to_owned(),
            0.0,
            0.0,
            "did:plc:bobw34test00000000000002".to_owned(),
        )
        .expect("record known writer");
    let writers: Vec<String> = serde_wasm_bindgen::from_value(
        client
            .list_channel_known_writers(cid.to_owned(), 0.0, 0.0)
            .expect("list known writers"),
    )
    .expect("decode known writers");
    assert!(writers.contains(&"did:plc:bobw34test00000000000002".to_owned()));
    assert!(writers.contains(&"did:plc:alicew34test000000000001".to_owned()));
}

// ═══════════════════════════════════════════════════════════════════════════
// Wave 4: OD-1C Pure Helpers, Lease Persistence, Outage Banner & Secret Strip
// ═══════════════════════════════════════════════════════════════════════════

#[wasm_bindgen_test]
fn wasm_od1c_pure_helpers_and_legacy_pds_strictness() {
    let group_did = "did:plc:groupw4test000000000001";
    let space_uri = format!("at:space/{group_did}/blue.catbird.chat.channels/default");

    assert_eq!(
        delegation_token_audience_js(group_did.to_owned()).expect("aud"),
        format!("{group_did}#atproto_pds")
    );
    assert_eq!(
        channel_space_group_did_js(space_uri.clone()).expect("group did"),
        group_did
    );
    assert!(
        channel_space_group_did_js(format!("{space_uri}#frag")).is_err(),
        "fragment must be rejected"
    );

    // Strict legacy-PDS detection: ONLY 404 or MethodNotFound / XRPCNotSupported.
    assert!(is_legacy_pds_spaces_unsupported_js(404, Vec::new()));
    assert!(is_legacy_pds_spaces_unsupported_js(
        400,
        br#"{"error":"MethodNotFound"}"#.to_vec()
    ));
    assert!(is_legacy_pds_spaces_unsupported_js(
        501,
        br#"{"error":"XRPCNotSupported"}"#.to_vec()
    ));
    // Modern PDS 400 InvalidRequest / 401 / 403 / 429 / 500 MUST NOT classify as legacy PDS!
    assert!(!is_legacy_pds_spaces_unsupported_js(
        400,
        br#"{"error":"InvalidRequest","message":"bad space"}"#.to_vec()
    ));
    assert!(!is_legacy_pds_spaces_unsupported_js(
        401,
        br#"{"error":"AuthenticationRequired"}"#.to_vec()
    ));
    assert!(!is_legacy_pds_spaces_unsupported_js(
        429,
        br#"{"error":"RateLimitExceeded"}"#.to_vec()
    ));
    assert!(!is_legacy_pds_spaces_unsupported_js(
        503,
        br#"{"error":"UpstreamUnavailable"}"#.to_vec()
    ));
}

#[wasm_bindgen_test]
fn wasm_od1c_static_invite_secret_stripping_preserves_approval_required() {
    let legacy_open = json!({
        "$type": "blue.catbird.chat.channel",
        "channelMode": "mls",
        "conversationId": "33333333-3333-4333-8333-333333333333",
        "sequencerDid": "did:web:chat.example",
        "name": "general",
        "order": 100,
        "historyVisibility": { "$type": "blue.catbird.chat.channel#historyShared" },
        "postPolicy": "allMembers",
        "joinAccess": {
            "$type": "blue.catbird.chat.channel#inviteLinkAccess",
            "inviteLinkId": "44444444-4444-4444-8444-444444444444",
            "inviteSecret": "static-secret-must-vanish",
            "mode": "approvalRequired"
        },
        "createdAt": "2026-12-29T00:00:00.000Z"
    });
    let raw = serde_json::to_string(&legacy_open).expect("serialize legacy record");

    // Disabled -> unchanged.
    let disabled_val: Value = serde_wasm_bindgen::from_value(
        strip_static_invite_secret_from_channel_record_json_js(raw.clone(), false)
            .expect("strip disabled"),
    )
    .expect("decode disabled result");
    assert_eq!(disabled_val["changed"], json!(false));
    assert!(disabled_val["recordJson"]
        .as_str()
        .unwrap()
        .contains("static-secret-must-vanish"));

    // Enabled -> stripped, converted to #delegationAccess with approvalRequired: true.
    let enabled_val: Value = serde_wasm_bindgen::from_value(
        strip_static_invite_secret_from_channel_record_json_js(raw, true).expect("strip enabled"),
    )
    .expect("decode enabled result");
    assert_eq!(enabled_val["changed"], json!(true));
    let cleaned_str = enabled_val["recordJson"].as_str().unwrap();
    assert!(!cleaned_str.contains("inviteSecret"));
    assert!(!cleaned_str.contains("static-secret-must-vanish"));
    let cleaned: Value = serde_json::from_str(cleaned_str).expect("parse cleaned record");
    assert_eq!(
        cleaned["joinAccess"]["$type"],
        json!("blue.catbird.chat.channel#delegationAccess")
    );
    assert_eq!(cleaned["joinAccess"]["approvalRequired"], json!(true));
}

#[wasm_bindgen_test]
fn wasm_od1c_delegation_leases_refresh_slot_outage_and_rate_limit_in_sqlite() {
    let key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let conn = SqliteConn::open_in_memory(key).expect("open in-memory SqliteConn");
    let member_did = "did:plc:alicew4test000000000001";
    let group_did = "did:plc:groupw4test000000000001";
    let space_uri = format!("at:space/{group_did}/blue.catbird.chat.channels/default");
    let t0 = 1_767_000_000_000i64;

    // 1. Refresh slot coordination: holder A acquires, holder B sees contention.
    let acq_a = conn
        .try_acquire_delegation_refresh_slot(member_did, &space_uri, group_did, "tab-a", t0, 15_000)
        .expect("tab-a acquire");
    assert!(acq_a.acquired);
    assert_eq!(acq_a.holder_id, "tab-a");

    let acq_b = conn
        .try_acquire_delegation_refresh_slot(
            member_did,
            &space_uri,
            group_did,
            "tab-b",
            t0 + 1_000,
            15_000,
        )
        .expect("tab-b contend");
    assert!(!acq_b.acquired);
    assert_eq!(acq_b.holder_id, "tab-a");

    // Pure JS evaluator matches SQLite behavior.
    let existing_row = conn
        .get_channel_delegation_lease(member_did, &space_uri)
        .expect("get lease")
        .expect("lease exists");
    let eval_b: DelegationRefreshSlotAcquisition = serde_wasm_bindgen::from_value(
        evaluate_delegation_refresh_slot_js(
            serde_wasm_bindgen::to_value(&existing_row).unwrap(),
            "tab-b".into(),
            (t0 + 1_000) as f64,
            Some(15_000.0),
        )
        .expect("evaluate slot"),
    )
    .expect("decode slot");
    assert!(!eval_b.acquired);

    // 2. Recording proactive lease clears refresh slot and sets ~4.5m TTL.
    let lease = conn
        .record_delegation_lease(
            member_did,
            &space_uri,
            group_did,
            t0 + 2_000,
            Some(OD1C_PROACTIVE_LEASE_TTL_MS),
        )
        .expect("record lease");
    assert_eq!(
        lease.lease_expires_at_ms,
        t0 + 2_000 + OD1C_PROACTIVE_LEASE_TTL_MS
    );
    assert!(!lease.stale_allow_active);

    // 3. Policy B stale-allow activates non-blocking outage banner for 15m grace window.
    let stale_row = conn
        .record_channel_auth_stale_allow(member_did, &space_uri, group_did, t0 + 10_000, None)
        .expect("record stale-allow");
    assert!(stale_row.stale_allow_active);
    let outage_active: ChannelAuthOutageState = serde_wasm_bindgen::from_value(
        compute_channel_auth_outage_state_js(
            serde_wasm_bindgen::to_value(&stale_row).unwrap(),
            Some((t0 + 11_000) as f64),
        )
        .expect("compute outage"),
    )
    .expect("decode outage");
    assert!(outage_active.active);
    assert!(outage_active.stale_grace_expires_at.is_some());
    assert!(outage_active.message.is_some());

    // After 15m grace window expires, outage banner is no longer active.
    let outage_expired: ChannelAuthOutageState = serde_wasm_bindgen::from_value(
        compute_channel_auth_outage_state_js(
            serde_wasm_bindgen::to_value(&stale_row).unwrap(),
            Some((t0 + 10_000 + OD1C_STALE_ALLOW_GRACE_MS + 1_000) as f64),
        )
        .expect("compute expired outage"),
    )
    .expect("decode expired outage");
    assert!(!outage_expired.active);

    // 4. `429 Retry-After` MUST NEVER grant stale-allow!
    let rl_row = conn
        .record_channel_auth_rate_limited(member_did, &space_uri, group_did, t0 + 20_000, 30)
        .expect("record 429");
    assert!(!rl_row.stale_allow_active);
    let rl_outage: ChannelAuthOutageState = serde_wasm_bindgen::from_value(
        compute_channel_auth_outage_state_js(
            serde_wasm_bindgen::to_value(&rl_row).unwrap(),
            Some((t0 + 21_000) as f64),
        )
        .expect("compute rl outage"),
    )
    .expect("decode rl outage");
    assert!(
        !rl_outage.active,
        "429 Retry-After must NEVER activate Policy B stale-allow"
    );
    assert!(rl_outage.retry_after_seconds.unwrap_or(0) >= 29);

    // 5. Healthy response clears outage & retry-after cleanly; wipe_all_tables wipes leases too.
    conn.clear_channel_auth_outage_if_active(member_did, &space_uri, t0 + 25_000)
        .expect("clear outage");
    let cleared = conn
        .get_channel_delegation_lease(member_did, &space_uri)
        .expect("get cleared")
        .expect("still present");
    assert!(!cleared.stale_allow_active);
    assert!(cleared.retry_after_until_ms.is_none());

    conn.wipe_all_tables().expect("wipe all tables");
    assert!(conn
        .get_channel_delegation_lease(member_did, &space_uri)
        .expect("get after wipe")
        .is_none());
}

#[wasm_bindgen_test]
fn wasm_od1c_client_flags_and_lease_api_roundtrip() {
    let client = open_test_client(
        "did:plc:alicew4client00000000001",
        "55555555-5555-4555-8555-555555555555",
    );
    let cid = "66666666-6666-4666-8666-666666666666";
    let group_did = "did:plc:groupw4client00000000001";
    let space_uri = format!("at:space/{group_did}/blue.catbird.chat.channels/default");

    assert!(!client.is_od1c_enforcement_enabled().expect("default false"));
    client
        .set_od1c_enforcement_enabled(true)
        .expect("enable global od1c");
    assert!(client.is_od1c_enforcement_enabled().expect("enabled true"));

    assert!(!client
        .is_channel_od1c_enabled(cid.to_owned())
        .expect("channel default false"));
    client
        .set_channel_od1c_enabled(cid.to_owned(), true)
        .expect("enable channel od1c");
    assert!(client
        .is_channel_od1c_enabled(cid.to_owned())
        .expect("channel enabled true"));

    // Refresh slot + lease + outage queries via WasmMlsClient bindings.
    let slot: DelegationRefreshSlotAcquisition = serde_wasm_bindgen::from_value(
        client
            .try_acquire_delegation_refresh_slot(
                space_uri.clone(),
                group_did.to_owned(),
                "worker-1".to_owned(),
                Some(15_000.0),
            )
            .expect("acquire slot"),
    )
    .expect("decode slot");
    assert!(slot.acquired);

    client
        .release_delegation_refresh_slot(space_uri.clone(), "worker-1".to_owned())
        .expect("release slot");

    let lease: ChannelDelegationLeaseRecord = serde_wasm_bindgen::from_value(
        client
            .record_delegation_lease(space_uri.clone(), group_did.to_owned(), Some(270_000.0))
            .expect("record lease"),
    )
    .expect("decode lease");
    assert_eq!(lease.channel_space_uri, space_uri);

    let fetched: ChannelDelegationLeaseRecord = serde_wasm_bindgen::from_value(
        client
            .get_channel_delegation_lease(space_uri.clone())
            .expect("get lease"),
    )
    .expect("decode fetched lease");
    assert_eq!(fetched.group_did, group_did);

    let outage: ChannelAuthOutageState = serde_wasm_bindgen::from_value(
        client
            .get_space_auth_outage_state(space_uri)
            .expect("get outage"),
    )
    .expect("decode outage");
    assert!(!outage.active);

    let active_outages: Vec<ChannelAuthOutageState> = serde_wasm_bindgen::from_value(
        client
            .list_active_channel_auth_outages()
            .expect("list outages"),
    )
    .expect("decode active outages");
    assert!(active_outages.is_empty());

    // Null lease projection returns inactive state.
    let empty_outage: ChannelAuthOutageState = serde_wasm_bindgen::from_value(
        compute_channel_auth_outage_state_js(JsValue::UNDEFINED, None).expect("empty outage"),
    )
    .expect("decode empty outage");
    assert!(!empty_outage.active);
}

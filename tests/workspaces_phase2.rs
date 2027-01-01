//! Phase 2 Scalable MLS Channels & Workstream C `C-Q1` WASM binding tests.
//!
//! Exercises:
//! 1. Pure exported `#[wasm_bindgen]` Wave 2 scaling helpers (`defaultChannelNotificationMode`,
//!    `computeCanonicalRosterHash`, `validateBatchComposition`, `computeCommitterJitterDelayMs`,
//!    `shouldRunChannelPcsSelfUpdate`) on `wasm32-unknown-unknown` inside Node.
//! 2. `C-Q1` (`openmls#2316`): copy-on-write `KvWriteOverlay` Welcome staging in
//!    `catbird-mls-web` (`WasmSqliteStorage::process_welcome_staged`) proves a damaged Welcome
//!    returns `Err` WITHOUT consuming the one-time `KeyPackageBundle` in SQLite, so a subsequent
//!    valid Welcome succeeds cleanly.
//! 3. `WasmMlsClient` Wave 2 channel scaling DTOs/state (`getChannelVerificationProgress`,
//!    `listChannelD1QuarantinedEntries`, `getChannelNotificationMode` >50 vs <=50 default,
//!    `committerFulfillmentDelayMs`).

#![cfg(target_arch = "wasm32")]

use std::rc::Rc;

use catbird_mls::client::channel_scaling::{
    channel_d1_quarantine_key, channel_d1_state_key, channel_member_count_key, ChannelD1LeafStatus,
    ChannelD1QuarantineRecord, ChannelD1VerificationState, ChannelVerificationProgress,
};
use catbird_mls::storage::driver_wasm::WasmSqlBackend;
use catbird_mls::storage::{OpenMlsKvProvider, OpenMlsKvStorage};
use catbird_mls_web::{
    clean_leaf_capabilities, compute_canonical_roster_hash_js as compute_canonical_roster_hash,
    compute_committer_jitter_delay_ms_js as compute_committer_jitter_delay_ms,
    default_channel_notification_mode_js as default_channel_notification_mode,
    should_run_channel_pcs_self_update_js as should_run_channel_pcs_self_update,
    validate_batch_composition_js as validate_batch_composition, SqliteConn, WasmMlsClient,
    WasmSqliteStorage, CIPHERSUITE,
};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use serde_json::json;
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::*;

fn js_val(value: &serde_json::Value) -> JsValue {
    js_sys::JSON::parse(&value.to_string()).expect("valid JSON value")
}

#[wasm_bindgen_test]
fn wave2_pure_helpers_match_spec_thresholds_and_reject_mixed_batches() {
    // OQ-7 default push notification mode: <=50 -> "all", >50 -> "mentions".
    assert_eq!(default_channel_notification_mode(1), "all");
    assert_eq!(default_channel_notification_mode(50), "all");
    assert_eq!(default_channel_notification_mode(51), "mentions");
    assert_eq!(default_channel_notification_mode(500), "mentions");

    // Canonical 32-byte rosterHash is order-independent (sorted strictly by userDid UTF-8 bytes)
    // and rejects duplicate userDid entries.
    let p_ab = js_val(&json!([
        { "userDid": "did:plc:alice", "role": "admin", "status": "active", "leafCount": 1 },
        { "userDid": "did:plc:bob", "role": "member", "status": "active", "leafCount": 2 }
    ]));
    let p_ba = js_val(&json!([
        { "userDid": "did:plc:bob", "role": "member", "status": "active", "leafCount": 2 },
        { "userDid": "did:plc:alice", "role": "admin", "status": "active", "leafCount": 1 }
    ]));
    let hash_ab = compute_canonical_roster_hash(p_ab).expect("hash ab");
    let hash_ba = compute_canonical_roster_hash(p_ba).expect("hash ba");
    assert_eq!(hash_ab.len(), 32);
    assert_eq!(hash_ab, hash_ba);

    let dup = js_val(&json!([
        { "userDid": "did:plc:alice", "role": "admin", "status": "active", "leafCount": 1 },
        { "userDid": "did:plc:alice", "role": "member", "status": "active", "leafCount": 1 }
    ]));
    assert!(compute_canonical_roster_hash(dup).is_err());

    // D-2 / O13 batch composition guard: pure joinAdd OK, add+replace OK, mixed joinAdd+replace REJECTED.
    validate_batch_composition(js_val(&json!(["joinAdd", "joinAdd"]))).expect("joinAdd batch ok");
    validate_batch_composition(js_val(&json!(["add", "replace"]))).expect("sibling batch ok");
    assert!(
        validate_batch_composition(js_val(&json!(["joinAdd", "replace"]))).is_err(),
        "mixing joinAdd and sibling replace in one batch must fail closed"
    );
    assert!(
        validate_batch_composition(js_val(&json!(["joinAdd", "add"]))).is_err(),
        "mixing joinAdd and sibling add in one batch must fail closed"
    );

    // Committer deterministic-jitter spreading: 0 ms <=10 leaves, 0..=3000 ms >10 leaves.
    let cid = "550e8400-e29b-41d4-a716-446655440200";
    let dev = "11111111-1111-4111-8111-111111111111";
    assert_eq!(
        compute_committer_jitter_delay_ms(cid.into(), 7, dev.into(), 10),
        0
    );
    let spread = compute_committer_jitter_delay_ms(cid.into(), 7, dev.into(), 11);
    assert!(spread <= 3_000);
    assert_eq!(
        spread,
        compute_committer_jitter_delay_ms(cid.into(), 7, dev.into(), 11)
    );

    // Relaxed active-sender PCS: passive lurker (0 sent) never triggers; active sender triggers at
    // >=500 sent or >=14 days.
    let now = 2_000_000_000_000.0;
    let fifteen_days_ms = 15.0 * 24.0 * 60.0 * 60.0 * 1000.0;
    assert!(!should_run_channel_pcs_self_update(
        0,
        now - fifteen_days_ms,
        now
    ));
    assert!(!should_run_channel_pcs_self_update(10, now - 60_000.0, now));
    assert!(should_run_channel_pcs_self_update(500, now - 60_000.0, now));
    assert!(should_run_channel_pcs_self_update(
        1,
        now - fifteen_days_ms,
        now
    ));
}

#[wasm_bindgen_test]
fn cq1_damaged_welcome_in_wasm_staging_overlay_preserves_one_time_key_package() {
    let alice_conn =
        Rc::new(SqliteConn::open_in_memory(&"a1".repeat(32)).expect("alice in-memory sqlite"));
    WasmSqliteStorage::ensure_schema(&alice_conn).expect("alice schema");
    let alice_provider =
        OpenMlsKvProvider::new(OpenMlsKvStorage::new(Rc::clone(&alice_conn))).expect("alice prov");

    let bob_conn =
        Rc::new(SqliteConn::open_in_memory(&"b2".repeat(32)).expect("bob in-memory sqlite"));
    WasmSqliteStorage::ensure_schema(&bob_conn).expect("bob schema");
    let bob_storage = WasmSqliteStorage::new(Rc::clone(&bob_conn));
    let bob_provider =
        OpenMlsKvProvider::new(OpenMlsKvStorage::new(Rc::clone(&bob_conn))).expect("bob prov");

    let alice_signer =
        SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("alice signer");
    let bob_signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("bob signer");
    let alice_cred = CredentialWithKey {
        credential: BasicCredential::new(b"did:plc:alice#dev-a".to_vec()).into(),
        signature_key: alice_signer.public().into(),
    };
    let bob_cred = CredentialWithKey {
        credential: BasicCredential::new(b"did:plc:bob#dev-b".to_vec()).into(),
        signature_key: bob_signer.public().into(),
    };

    let bob_kp_bundle = KeyPackage::builder()
        .leaf_node_capabilities(clean_leaf_capabilities())
        .build(CIPHERSUITE, &bob_provider, &bob_signer, bob_cred)
        .expect("bob kp");
    let bob_kp = bob_kp_bundle.key_package().clone();

    let create_cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(clean_leaf_capabilities())
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut alice_group = MlsGroup::new(&alice_provider, &alice_signer, &create_cfg, alice_cred)
        .expect("alice group");
    let (_, welcome_out, _) = alice_group
        .add_members(&alice_provider, &alice_signer, &[bob_kp])
        .expect("add bob");
    alice_group
        .merge_pending_commit(&alice_provider)
        .expect("merge");
    let valid_welcome_bytes = welcome_out
        .tls_serialize_detached()
        .expect("serialize welcome");

    // Corrupt a byte inside the encrypted GroupInfo payload so Welcome staging fails AFTER
    // OpenMLS looks up and deletes the one-time KeyPackageBundle from its StorageProvider.
    let mut damaged_welcome_bytes = valid_welcome_bytes.clone();
    let flip_idx = damaged_welcome_bytes.len() - 4;
    damaged_welcome_bytes[flip_idx] ^= 0xFF;

    let join_cfg = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();

    // 1. Damaged Welcome through `process_welcome_staged` MUST fail AND preserve Bob's KP.
    let damaged_res: Result<(), catbird_mls::MLSError> =
        bob_storage.process_welcome_staged(|staging_provider| {
            let MlsMessageBodyIn::Welcome(welcome) =
                MlsMessageIn::tls_deserialize_exact(&damaged_welcome_bytes)
                    .map_err(|e| catbird_mls::MLSError::Cryptography(format!("deser: {e:?}")))?
                    .extract()
            else {
                return Err(catbird_mls::MLSError::Cryptography("not welcome".into()));
            };
            let staged =
                StagedWelcome::new_from_welcome(staging_provider, &join_cfg, welcome, None)
                    .map_err(|e| catbird_mls::MLSError::Cryptography(format!("stage: {e:?}")))?;
            let _group = staged
                .into_group(staging_provider)
                .map_err(|e| catbird_mls::MLSError::Cryptography(format!("into_group: {e:?}")))?;
            Ok(())
        });
    assert!(damaged_res.is_err(), "damaged Welcome must fail staging");

    // 2. Subsequent valid Welcome using the SAME one-time KeyPackage MUST succeed!
    let valid_group_id: Vec<u8> = bob_storage
        .process_welcome_staged(|staging_provider| {
            let MlsMessageBodyIn::Welcome(welcome) =
                MlsMessageIn::tls_deserialize_exact(&valid_welcome_bytes)
                    .map_err(|e| catbird_mls::MLSError::Cryptography(format!("deser: {e:?}")))?
                    .extract()
            else {
                return Err(catbird_mls::MLSError::Cryptography("not welcome".into()));
            };
            let staged =
                StagedWelcome::new_from_welcome(staging_provider, &join_cfg, welcome, None)
                    .map_err(|e| catbird_mls::MLSError::Cryptography(format!("stage: {e:?}")))?;
            let group = staged
                .into_group(staging_provider)
                .map_err(|e| catbird_mls::MLSError::Cryptography(format!("into_group: {e:?}")))?;
            Ok::<Vec<u8>, catbird_mls::MLSError>(group.group_id().as_slice().to_vec())
        })
        .expect("valid Welcome must succeed because damaged Welcome preserved one-time KP");
    assert_eq!(valid_group_id, alice_group.group_id().as_slice());
}

#[wasm_bindgen_test]
fn wasm_client_wave2_d1_progress_quarantine_and_notification_mode_defaults() {
    let cid_small = "550e8400-e29b-41d4-a716-446655440301";
    let cid_large = "550e8400-e29b-41d4-a716-446655440302";
    let dev = "11111111-1111-4111-8111-111111111111";

    let client = WasmMlsClient::open_in_memory_for_test(
        "did:plc:alice234567234567234567a".into(),
        dev.into(),
        "did:web:chat.catbird.blue".into(),
        "https://chat.catbird.blue".into(),
        "https://pds.example".into(),
        "ab".repeat(32),
    )
    .expect("open in-memory client");

    let backend = client.test_backend();
    // Seed small (50 members -> "all") and large (120 members -> "mentions") channels.
    backend
        .put_account_meta(&channel_member_count_key(cid_small), "50", 1_000)
        .unwrap();
    backend
        .put_account_meta(&channel_member_count_key(cid_large), "120", 1_000)
        .unwrap();
    assert_eq!(
        client
            .get_channel_notification_mode(cid_small.into())
            .expect("small mode"),
        "all"
    );
    assert_eq!(
        client
            .get_channel_notification_mode(cid_large.into())
            .expect("large mode"),
        "mentions"
    );

    // Seed ChannelD1VerificationState with 1 verified, 1 pending, 1 failed leaf.
    let mut d1 = ChannelD1VerificationState::default();
    d1.upsert_leaf(
        "did:plc:alice",
        "dev-1",
        &[1u8; 32],
        ChannelD1LeafStatus::Verified,
        1_000,
    );
    d1.upsert_leaf(
        "did:plc:bob",
        "dev-2",
        &[2u8; 32],
        ChannelD1LeafStatus::Pending,
        1_000,
    );
    d1.upsert_leaf(
        "did:plc:mallory",
        "dev-evil",
        &[3u8; 32],
        ChannelD1LeafStatus::Failed {
            reason: "O12: conflicting PDS key".into(),
        },
        1_000,
    );
    backend
        .put_account_meta(
            &channel_d1_state_key(cid_large),
            &serde_json::to_string(&d1).unwrap(),
            1_000,
        )
        .unwrap();

    let progress_js = client
        .get_channel_verification_progress(cid_large.into())
        .expect("d1 progress");
    let progress: ChannelVerificationProgress =
        serde_wasm_bindgen::from_value(progress_js).expect("decode progress");
    assert_eq!(progress.total_leaves, 3);
    assert_eq!(progress.verified_leaves, 1);
    assert_eq!(progress.pending_leaves, 1);
    assert_eq!(progress.failed_leaves, 1);
    assert!(!progress.fully_verified);
    assert_eq!(
        progress.quarantined_leaf_identities,
        vec!["did:plc:mallory#dev-evil".to_string()]
    );

    // Seed an O12 quarantine record and verify listChannelD1QuarantinedEntries returns it sorted.
    let q_rec = ChannelD1QuarantineRecord {
        conversation_id: cid_large.into(),
        seq: 42,
        entry_id: "entry-42".into(),
        claimed_sender_did: "did:plc:mallory".into(),
        claimed_device_id: "dev-evil".into(),
        reason: "O12: conflicting PDS key".into(),
        recorded_at_ms: 2_000,
    };
    backend
        .put_account_meta(
            &channel_d1_quarantine_key(cid_large, 42),
            &serde_json::to_string(&q_rec).unwrap(),
            2_000,
        )
        .unwrap();
    let q_js = client
        .list_channel_d1_quarantined_entries(cid_large.into())
        .expect("list quarantine");
    let q_list: Vec<ChannelD1QuarantineRecord> =
        serde_wasm_bindgen::from_value(q_js).expect("decode quarantine");
    assert_eq!(q_list, vec![q_rec]);

    // Committer delay on a non-joined room returns 0.
    assert_eq!(
        client
            .committer_fulfillment_delay_ms(cid_large.into())
            .expect("delay"),
        0
    );
}

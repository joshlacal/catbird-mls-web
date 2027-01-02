//! Real dedicated-Worker OPFS checks. These are not host smoke tests.
#![cfg(target_arch = "wasm32")]
use std::rc::Rc;

use catbird_mls::{
    storage::driver_wasm::{WasmAccountDb, WasmSqlBackend},
    MLSError,
};
use catbird_mls_web::{SqliteConn, WasmSqliteError, WasmSqliteStorage};
use wasm_bindgen_test::*;
wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[wasm_bindgen_test]
async fn encrypted_transaction_reopens_and_rollback_preserves_previous_state() {
    SqliteConn::initialize_opfs().await.unwrap();
    let pool = sqlite_wasm_vfs::sahpool::install::<sqlite_wasm_rs::WasmOsCallback>(
        &sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfg::default(),
        false,
    )
    .await
    .unwrap();
    assert!(pool.capacity() >= 128);
    let path = format!("transaction-{}.db", uuid::Uuid::new_v4());
    let key = "ab".repeat(32);
    {
        let conn = SqliteConn::open(&path, &key).unwrap();
        WasmSqliteStorage::ensure_schema(&conn).unwrap();
        assert_eq!(
            conn.query_text("PRAGMA journal_mode;", &[], 1).unwrap(),
            vec![vec![Some("delete".into())]]
        );
        assert_eq!(
            conn.query_text("PRAGMA synchronous;", &[], 1).unwrap(),
            vec![vec![Some("2".into())]]
        );
        assert!(
            matches!(
                SqliteConn::open(&path, &key),
                Err(WasmSqliteError::Sqlite { code: 5, .. })
            ),
            "a second live connection must not take the same OPFS handle"
        );
        conn.transaction(|| -> Result<(), WasmSqliteError> {
            conn.put(b"crypto", b"prepared")?;
            conn.put(b"journal", b"exact signed bytes")
        })
        .unwrap();
        conn.ensure_durable().unwrap();
        let rollback: Result<(), WasmSqliteError> = conn.transaction(|| {
            conn.put(b"crypto", b"wrong")?;
            assert!(conn.ensure_durable().is_err());
            Err(WasmSqliteError::Serialization("injected failure".into()))
        });
        assert!(rollback.is_err());
    }
    let rollback_modes = (
        journal_mode_rollback_results("delete"),
        journal_mode_rollback_results("persist"),
        journal_mode_rollback_results("truncate"),
    );
    assert_eq!(
        rollback_modes,
        ([true; 3], [true; 3], [true; 3]),
        "the 512-sector OPFS adapter must preserve sqlite3mc rollback across DELETE, PERSIST, and TRUNCATE"
    );
    // Drop and reacquire the actual OPFS SyncAccessHandles before reopening.
    let pool = sqlite_wasm_vfs::sahpool::install::<sqlite_wasm_rs::WasmOsCallback>(
        &sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfg::default(),
        false,
    )
    .await
    .unwrap();
    pool.pause().unwrap();
    pool.resume().await.unwrap();
    let conn = SqliteConn::open(&path, &key).unwrap();
    assert_eq!(conn.get(b"crypto").unwrap().unwrap(), b"prepared");
    assert_eq!(
        conn.get(b"journal").unwrap().unwrap(),
        b"exact signed bytes"
    );
    drop(conn);
    assert!(SqliteConn::open(&path, &"cd".repeat(32)).is_err());
    assert!(SqliteConn::open(&path, "").is_err());
}

fn open_with_journal_mode(mode: &str, scenario: &str) -> Rc<SqliteConn> {
    let path = format!("{scenario}-{mode}-{}.db", uuid::Uuid::new_v4());
    let conn = Rc::new(SqliteConn::open(&path, &"ef".repeat(32)).unwrap());
    conn.exec_raw(&format!("PRAGMA journal_mode = {mode};"))
        .unwrap();
    assert_eq!(
        conn.query_text("PRAGMA journal_mode;", &[], 1).unwrap(),
        vec![vec![Some(mode.into())]]
    );
    conn
}

fn raw_multi_page_rollback(mode: &str) -> bool {
    let conn = open_with_journal_mode(mode, "raw-rollback");
    let original = vec![b'o'; 16 * 1024];
    let changed = vec![b'x'; 16 * 1024];
    conn.transaction(|| -> Result<(), WasmSqliteError> {
        for key in [b"raw-a".as_slice(), b"raw-b", b"raw-c"] {
            conn.put(key, &original)?;
        }
        Ok(())
    })
    .unwrap();
    conn.exec_raw("BEGIN IMMEDIATE").unwrap();
    for key in [b"raw-a".as_slice(), b"raw-b", b"raw-c"] {
        conn.put(key, &changed).unwrap();
    }
    conn.exec_raw("ROLLBACK").unwrap();
    [b"raw-a".as_slice(), b"raw-b", b"raw-c"]
        .into_iter()
        .all(|key| conn.get(key).ok().flatten().as_deref() == Some(original.as_slice()))
}

fn write_tx_error_rollback(mode: &str) -> bool {
    let conn = open_with_journal_mode(mode, "write-tx-error");
    let db = WasmAccountDb::new(conn);
    let changed = "x".repeat(16 * 1024);
    let failed: Result<(), MLSError> = db.write_tx(|tx| {
        for key in ["error-a", "error-b", "error-c"] {
            tx.put_account_meta(key, &changed, 1)?;
        }
        Err(MLSError::Internal("injected rollback".into()))
    });
    failed.is_err()
        && ["error-a", "error-b", "error-c"]
            .into_iter()
            .all(|key| matches!(db.backend().get_account_meta(key), Ok(None)))
}

fn rollback_after_commit(mode: &str) -> bool {
    let conn = open_with_journal_mode(mode, "rollback-after-commit");
    let db = WasmAccountDb::new(conn);
    let original = "o".repeat(16 * 1024);
    let changed = "x".repeat(16 * 1024);
    db.write_tx(|tx| {
        for key in ["prior-a", "prior-b", "prior-c"] {
            tx.put_account_meta(key, &original, 2)?;
        }
        Ok(())
    })
    .unwrap();
    let failed: Result<(), MLSError> = db.write_tx(|tx| {
        for key in ["prior-a", "prior-b", "prior-c"] {
            tx.put_account_meta(key, &changed, 3)?;
        }
        Err(MLSError::Internal("injected rollback after commit".into()))
    });
    failed.is_err()
        && ["prior-a", "prior-b", "prior-c"].into_iter().all(|key| {
            db.backend().get_account_meta(key).ok().flatten().as_deref() == Some(original.as_str())
        })
}

fn journal_mode_rollback_results(mode: &str) -> [bool; 3] {
    [
        raw_multi_page_rollback(mode),
        write_tx_error_rollback(mode),
        rollback_after_commit(mode),
    ]
}

#[wasm_bindgen_test]
fn verified_erasure_scrubs_only_covered_frames_including_orphans() {
    use catbird_mls::client::deletion_authority::{AppliedAccountDeletion, StoredAccountDeletion};
    use catbird_mls::storage::{LabyrinthQueueRow, MessageRow};
    use serde_json::json;

    let db = WasmAccountDb::new(SqliteConn::open_in_memory(&"ad".repeat(32)).unwrap());
    let sender = "did:plc:fixture";
    let cid = "fixture-conversation";
    let applied = AppliedAccountDeletion {
        seq: 10,
        signed_at_ms: 1_000_000,
        operation_id: "first".into(),
        actor_device_id: Some("phone".into()),
    };
    let cutoff = applied.purge_bound_ms();
    let marker = StoredAccountDeletion::Signed(applied);
    db.write_tx(|tx| {
        for (id, seq, issued) in [("before", 1, cutoff), ("orphan", 2, cutoff),
                                   ("later", 3, cutoff + 1), ("afterseq", 11, cutoff)] {
            let receipt = json!({"sender_device_did_url": format!("{sender}#phone"),
                "seq": seq, "issued_at_ms": issued}).to_string();
            let evidence = json!({"labyrinth_frame_json":"fixture frame", "sequencer_receipt_json": receipt,
                "sender_did":sender, "created_at_ms":1});
            if id != "orphan" {
                tx.insert_message(&MessageRow {message_id: id.into(), conversation_id: cid.into(),
                    group_id: vec![], epoch: 1, seq, sender_did: sender.into(), sender_device_id: "phone".into(),
                    plaintext_json: "fixture frame".into(), created_at_ms: 1, is_own: false})?;
            }
            tx.put_labyrinth_state(&format!("native.message:{cid}:{id}"), &serde_json::to_vec(&evidence)?, 1)?;
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {item_id:id.into(), conversation_id:cid.into(),
                group_id_hex:"00".into(), seq, payload_bytes: serde_json::to_vec(&evidence)?, created_at_ms:1})?;
        }
        // The previous browser writer could leave orphan plaintext after deleting display rows.
        // Reopening with an already applied marker must repair exactly the same covered frames.
        tx.put_labyrinth_state(&catbird_mls::client::chat_wire::account_deletion_key(cid, sender),
            &marker.encode().unwrap(), 1)?;
        tx.repair_legacy_erasure_evidence(2)?;
        tx.repair_legacy_erasure_evidence(3)?;
        for (id, retained) in [("before",false),("orphan",false),("later",true),("afterseq",true)] {
            assert_eq!(tx.get_message(id)?.is_some(), retained);
            assert_eq!(tx.get_labyrinth_state(&format!("native.message:{cid}:{id}"))?.is_some(), retained);
        }
        let queue = tx.list_labyrinth_queue(Some(cid), 100)?;
        assert_eq!(queue.iter().map(|r| r.item_id.as_str()).collect::<Vec<_>>(), ["later","afterseq"]);
        Ok(())
    }).unwrap();
}

#[wasm_bindgen_test]
async fn space_uri_rewrite_covers_send_journals_and_staged_openings() {
    use catbird_mls::storage::space_uri_rewrite::SPACE_URI_REWRITE_MARKER_KEY;
    SqliteConn::initialize_opfs().await.unwrap();
    let path = format!("space-uri-rewrite-{}.db", uuid::Uuid::new_v4());
    let key = "ac".repeat(32);
    let legacy = "at://did:web:ds.example/space/blue.catbird.partridge.conversation/c1-0";
    let current = "at:space/did:web:ds.example/blue.catbird.partridge.conversation/c1-0";
    // Signed bytes that happen to hold a legacy-form URI must survive unchanged.
    let send = serde_json::json!({
        "body": {"$type": "blue.catbird.chat.defs#applicationSendBody", "sendCounter": 7,
                 "aad": {"note": legacy}},
        "archive": {"space_uri": legacy, "labyrinth_frame_json": format!("{{\"s\":\"{legacy}\"}}")},
    });
    let opening = serde_json::json!({
        "space_uri": legacy,
        "labyrinth_frame_json": format!("{{\"s\":\"{legacy}\"}}"),
        "sequencer_receipt_json": format!("{{\"space\":\"{legacy}\"}}"),
    });
    let rows = [
        ("application_send:c1:m1", send.to_string()),
        ("c33_pending_opening:c1", opening.to_string()),
        ("c33_pending_opening:c2", "archived".to_string()),
        // A similar key outside the journal prefixes is not touched.
        ("xapplication_send:c1:m1", send.to_string()),
    ];
    {
        let conn = SqliteConn::open(&path, &key).unwrap();
        for (k, v) in &rows {
            conn.exec_with_text_params(
                "INSERT OR REPLACE INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, ?2, 0)",
                &[(1, *k), (2, v.as_str())],
            )
            .unwrap();
        }
        // A fresh database is already marked; clear it to model a pre-rewrite database.
        conn.exec_with_text_params(
            "DELETE FROM account_meta WHERE key = ?1",
            &[(1, SPACE_URI_REWRITE_MARKER_KEY)],
        )
        .unwrap();
    }
    let read = |conn: &SqliteConn, k: &str| -> String {
        conn.query_text(
            "SELECT value_json FROM account_meta WHERE key = ?1",
            &[(1, k)],
            1,
        )
        .unwrap()[0][0]
            .clone()
            .unwrap()
    };
    let expect = |conn: &SqliteConn| {
        let send_after: serde_json::Value =
            serde_json::from_str(&read(conn, "application_send:c1:m1")).unwrap();
        assert_eq!(send_after["archive"]["space_uri"], current);
        assert_eq!(
            send_after["body"], send["body"],
            "signed request body unchanged"
        );
        assert_eq!(
            send_after["archive"]["labyrinth_frame_json"],
            send["archive"]["labyrinth_frame_json"]
        );
        let opening_after: serde_json::Value =
            serde_json::from_str(&read(conn, "c33_pending_opening:c1")).unwrap();
        assert_eq!(opening_after["space_uri"], current);
        assert_eq!(
            opening_after["labyrinth_frame_json"],
            opening["labyrinth_frame_json"]
        );
        assert_eq!(
            opening_after["sequencer_receipt_json"],
            opening["sequencer_receipt_json"]
        );
        assert_eq!(read(conn, "c33_pending_opening:c2"), "archived");
        let other: serde_json::Value =
            serde_json::from_str(&read(conn, "xapplication_send:c1:m1")).unwrap();
        assert_eq!(other["archive"]["space_uri"], legacy);
        assert_eq!(read(conn, SPACE_URI_REWRITE_MARKER_KEY), "1");
    };
    {
        let conn = SqliteConn::open(&path, &key).unwrap();
        expect(&conn);
        // Re-running over already rewritten values changes nothing.
        conn.exec_with_text_params(
            "DELETE FROM account_meta WHERE key = ?1",
            &[(1, SPACE_URI_REWRITE_MARKER_KEY)],
        )
        .unwrap();
    }
    let conn = SqliteConn::open(&path, &key).unwrap();
    expect(&conn);
}

#[wasm_bindgen_test]
async fn pre_cutover_0x004d_opfs_db_triggers_unsupported_generation_and_reset_recovers_cleanly() {
    use catbird_mls_web::{
        CHAT_DATA_GENERATION, CHAT_DATA_GENERATION_KEY, LOCAL_STATE_FORMAT_KEY,
        LOCAL_STATE_FORMAT_VERSION,
    };

    SqliteConn::initialize_opfs().await.unwrap();
    let path = format!("generation-reset-{}.db", uuid::Uuid::new_v4());
    let key = "de".repeat(32);

    // 1. Fresh DB opens cleanly and stamps the 2026-12-pq0010 generation + format version 2.
    {
        let conn = SqliteConn::open(&path, &key).unwrap();
        assert_eq!(
            conn.query_text(
                "SELECT value_json FROM account_meta WHERE key = ?1",
                &[(1, LOCAL_STATE_FORMAT_KEY)],
                1,
            )
            .unwrap()[0][0]
                .as_deref(),
            Some(LOCAL_STATE_FORMAT_VERSION.to_string().as_str())
        );
        assert_eq!(
            conn.query_text(
                "SELECT value_json FROM account_meta WHERE key = ?1",
                &[(1, CHAT_DATA_GENERATION_KEY)],
                1,
            )
            .unwrap()[0][0]
                .as_deref(),
            Some(CHAT_DATA_GENERATION)
        );
        conn.put(b"sentinel", b"pq0010-fresh").unwrap();
    }

    // 2. Reopening a stamped 2026-12-pq0010 DB succeeds without reset.
    {
        let (conn, was_reset) = SqliteConn::open_or_reset_unsupported(&path, &key).unwrap();
        assert!(!was_reset);
        assert_eq!(
            conn.get(b"sentinel").unwrap().as_deref(),
            Some(b"pq0010-fresh".as_slice())
        );

        // Simulate a pre-cutover 0x004D DB: format version 1, no chat_data_generation stamp.
        conn.exec_with_text_params(
            "INSERT OR REPLACE INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, '1', 0)",
            &[(1, LOCAL_STATE_FORMAT_KEY)],
        )
        .unwrap();
        conn.exec_with_text_params(
            "DELETE FROM account_meta WHERE key = ?1",
            &[(1, CHAT_DATA_GENERATION_KEY)],
        )
        .unwrap();
    }

    // 3. Plain SqliteConn::open rejects the pre-cutover DB with UnsupportedDataGeneration.
    match SqliteConn::open(&path, &key) {
        Err(WasmSqliteError::UnsupportedDataGeneration(err)) => {
            assert_eq!(err.found_format, 1);
            assert_eq!(err.required_format, LOCAL_STATE_FORMAT_VERSION);
            assert_eq!(err.found_generation, None);
            assert_eq!(err.required_generation, CHAT_DATA_GENERATION);
        }
        Ok(_) => panic!("expected UnsupportedDataGeneration, got Ok"),
        Err(other) => panic!("expected UnsupportedDataGeneration, got {other:?}"),
    }

    // 4. open_or_reset_unsupported unlinks the stale OPFS DB and creates a clean 2026-12-pq0010 DB.
    {
        let (conn, was_reset) = SqliteConn::open_or_reset_unsupported(&path, &key).unwrap();
        assert!(was_reset);
        assert_eq!(conn.get(b"sentinel").unwrap(), None);
        assert_eq!(
            conn.query_text(
                "SELECT value_json FROM account_meta WHERE key = ?1",
                &[(1, CHAT_DATA_GENERATION_KEY)],
                1,
            )
            .unwrap()[0][0]
                .as_deref(),
            Some(CHAT_DATA_GENERATION)
        );
    }

    // 5. Subsequent open succeeds cleanly.
    let conn = SqliteConn::open(&path, &key).unwrap();
    drop(conn);
    SqliteConn::delete_opfs_database(&path).unwrap();
}

#[wasm_bindgen_test]
async fn wasm_mls_client_open_resets_legacy_0x004d_opfs_db_and_reports_local_state_was_reset() {
    use catbird_mls_web::{
        WasmMlsClient, CHAT_DATA_GENERATION, CHAT_DATA_GENERATION_KEY, LOCAL_STATE_FORMAT_KEY,
        LOCAL_STATE_FORMAT_VERSION,
    };

    SqliteConn::initialize_opfs().await.unwrap();
    let db_path = format!("wasm-client-reset-{}.db", uuid::Uuid::new_v4());
    let key = "ef".repeat(32);
    let account_did = "did:plc:legacyreset000000000000001";
    let device_id = "00000000-0000-4000-8000-00000000c001";
    let home_ds_did = "did:web:ds.catbird.test";
    let home_ds_endpoint = "https://ds.catbird.test";
    let pds_endpoint = "https://pds.catbird.test";

    // 1. Seed a legacy pre-cutover 0x004D OPFS database (format version 1, no chat_data_generation).
    {
        let conn = SqliteConn::open(&db_path, &key).unwrap();
        conn.put(b"legacy-sentinel", b"0x004d-state").unwrap();
        conn.exec_with_text_params(
            "INSERT OR REPLACE INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, '1', 0)",
            &[(1, LOCAL_STATE_FORMAT_KEY)],
        )
        .unwrap();
        conn.exec_with_text_params(
            "DELETE FROM account_meta WHERE key = ?1",
            &[(1, CHAT_DATA_GENERATION_KEY)],
        )
        .unwrap();
    }

    // 2. WasmMlsClient::open_with_db_path_async automatically unlinks the old DB, initializes a
    //    clean 2026-12-pq0010 DB, and reports local_state_was_reset() == true.
    let mut client = WasmMlsClient::open_with_db_path_async(
        account_did.into(),
        device_id.into(),
        home_ds_did.into(),
        home_ds_endpoint.into(),
        pds_endpoint.into(),
        key.clone(),
        &db_path,
    )
    .await
    .unwrap();
    assert!(
        client.local_state_was_reset(),
        "reset open must report local_state_was_reset() == true"
    );
    client.close();

    // 3. Verify the stale sentinel is gone and the fresh DB is stamped with 2026-12-pq0010 + v2.
    {
        let conn = SqliteConn::open(&db_path, &key).unwrap();
        assert_eq!(conn.get(b"legacy-sentinel").unwrap(), None);
        assert_eq!(
            conn.query_text(
                "SELECT value_json FROM account_meta WHERE key = ?1",
                &[(1, LOCAL_STATE_FORMAT_KEY)],
                1,
            )
            .unwrap()[0][0]
                .as_deref(),
            Some(LOCAL_STATE_FORMAT_VERSION.to_string().as_str())
        );
        assert_eq!(
            conn.query_text(
                "SELECT value_json FROM account_meta WHERE key = ?1",
                &[(1, CHAT_DATA_GENERATION_KEY)],
                1,
            )
            .unwrap()[0][0]
                .as_deref(),
            Some(CHAT_DATA_GENERATION)
        );
    }

    // 4. Reopening the stamped DB succeeds with local_state_was_reset() == false.
    let mut reopened = WasmMlsClient::open_with_db_path_async(
        account_did.into(),
        device_id.into(),
        home_ds_did.into(),
        home_ds_endpoint.into(),
        pds_endpoint.into(),
        key,
        &db_path,
    )
    .await
    .unwrap();
    assert!(
        !reopened.local_state_was_reset(),
        "subsequent open on 2026-12-pq0010 DB must report local_state_was_reset() == false"
    );
    reopened.close();
    SqliteConn::delete_opfs_database(&db_path).unwrap();
}

#[wasm_bindgen_test]
async fn opfs_lock_fails_fast_when_held_and_releases_on_error_and_handoff() {
    use catbird_mls_web::sqlite_conn::{
        arm_opfs_init_failure_for_test, clear_opfs_init_failure_for_test, opfs_owner_held_for_test,
    };
    use wasm_bindgen::{closure::Closure, JsCast, JsValue};

    // Start from a clean released state in case an earlier test in this worker acquired OPFS.
    SqliteConn::release_opfs_owner_async().await.unwrap();
    assert!(!opfs_owner_held_for_test());

    // 1. Hold the origin-wide Web Lock externally to simulate another active Worker.
    let navigator = js_sys::Reflect::get(&js_sys::global(), &"navigator".into()).unwrap();
    let locks = js_sys::Reflect::get(&navigator, &"locks".into()).unwrap();
    let request: js_sys::Function = js_sys::Reflect::get(&locks, &"request".into())
        .unwrap()
        .dyn_into()
        .unwrap();

    let mut acquired_resolve = None;
    let acquired = js_sys::Promise::new(&mut |resolve, _| acquired_resolve = Some(resolve));
    let acquired_resolve = acquired_resolve.unwrap();
    let mut release_external_lock = None;
    let hold_external = js_sys::Promise::new(&mut |resolve, _| {
        release_external_lock = Some(resolve);
    });
    let external_cb = Closure::once_into_js(move |_lock: JsValue| -> JsValue {
        let _ = acquired_resolve.call0(&JsValue::UNDEFINED);
        hold_external.into()
    });
    let external_done: js_sys::Promise = request
        .call2(
            &locks,
            &"catbird-mls-web:opfs-sahpool-owner".into(),
            &external_cb,
        )
        .unwrap()
        .dyn_into()
        .unwrap();
    wasm_bindgen_futures::JsFuture::from(acquired)
        .await
        .unwrap();

    // Calling initialize_opfs while another Worker holds the lock must fail fast with SQLITE_BUSY (5).
    let busy_err = SqliteConn::initialize_opfs().await.unwrap_err();
    assert!(
        matches!(busy_err, WasmSqliteError::Sqlite { code: 5, .. }),
        "expected SQLITE_BUSY (5) when OPFS lock is held, got: {busy_err:?}"
    );
    assert!(!opfs_owner_held_for_test());

    // Release the simulated external Worker lock and wait for Web Locks settlement.
    let _ = release_external_lock.unwrap().call0(&JsValue::UNDEFINED);
    wasm_bindgen_futures::JsFuture::from(external_done)
        .await
        .unwrap();

    // 2. Inject failure in sahpool::install and verify Web Lock + OPFS_OWNER are released.
    arm_opfs_init_failure_for_test("install");
    let install_err = SqliteConn::initialize_opfs().await.unwrap_err();
    clear_opfs_init_failure_for_test();
    assert!(
        install_err
            .to_string()
            .contains("injected sahpool::install failure"),
        "expected injected install failure, got: {install_err:?}"
    );
    assert!(
        !opfs_owner_held_for_test(),
        "OPFS_OWNER must reset to false after sahpool::install failure"
    );

    // 3. Inject failure in pool.ensure_capacity and verify Web Lock + OPFS_OWNER are released.
    arm_opfs_init_failure_for_test("ensure_capacity");
    let cap_err = SqliteConn::initialize_opfs().await.unwrap_err();
    clear_opfs_init_failure_for_test();
    assert!(
        cap_err
            .to_string()
            .contains("injected ensure_capacity failure"),
        "expected injected ensure_capacity failure, got: {cap_err:?}"
    );
    assert!(
        !opfs_owner_held_for_test(),
        "OPFS_OWNER must reset to false after ensure_capacity failure"
    );

    // 4. Subsequent initialize_opfs acquires the lock cleanly and opens a DB.
    SqliteConn::initialize_opfs().await.unwrap();
    assert!(opfs_owner_held_for_test());
    let path = format!("handoff-{}.db", uuid::Uuid::new_v4());
    let key = "12".repeat(32);
    {
        let _conn = SqliteConn::open(&path, &key).unwrap();
        // Cannot release while a database is still open.
        assert!(matches!(
            SqliteConn::release_opfs_owner(),
            Err(WasmSqliteError::Sqlite { code: 5, .. })
        ));
    }

    // 5. After closing the DB, release_opfs_owner_async frees the Web Lock cleanly.
    SqliteConn::release_opfs_owner_async().await.unwrap();
    assert!(!opfs_owner_held_for_test());

    // Probe with ifAvailable: true to verify the Web Lock is actually free.
    let options = js_sys::Object::new();
    js_sys::Reflect::set(&options, &"mode".into(), &"exclusive".into()).unwrap();
    js_sys::Reflect::set(&options, &"ifAvailable".into(), &JsValue::TRUE).unwrap();
    let probe_cb =
        Closure::once_into_js(|lock: JsValue| -> JsValue { JsValue::from_bool(!lock.is_null()) });
    let probe_promise: js_sys::Promise = request
        .call3(
            &locks,
            &"catbird-mls-web:opfs-sahpool-owner".into(),
            &options,
            &probe_cb,
        )
        .unwrap()
        .dyn_into()
        .unwrap();
    let probe_granted = wasm_bindgen_futures::JsFuture::from(probe_promise)
        .await
        .unwrap();
    assert_eq!(
        probe_granted.as_bool(),
        Some(true),
        "OPFS Web Lock must be immediately available after release_opfs_owner"
    );

    // Re-initialize and clean up the test DB.
    SqliteConn::initialize_opfs().await.unwrap();
    SqliteConn::delete_opfs_database(&path).unwrap();
}

#[wasm_bindgen_test]
async fn statement_cache_reuses_resets_on_error_and_closes_cleanly_for_reopen() {
    SqliteConn::initialize_opfs().await.unwrap();
    let path = format!("stmt-cache-{}.db", uuid::Uuid::new_v4());
    let key = "34".repeat(32);

    {
        let conn = SqliteConn::open(&path, &key).unwrap();

        // Verify OPFS memory PRAGMAs alongside canonical durability PRAGMAs.
        assert_eq!(
            conn.query_text("PRAGMA temp_store;", &[], 1).unwrap(),
            vec![vec![Some("2".into())]],
            "PRAGMA temp_store must be MEMORY (2)"
        );
        assert_eq!(
            conn.query_text("PRAGMA cache_size;", &[], 1).unwrap(),
            vec![vec![Some("-16384".into())]],
            "PRAGMA cache_size must be -16384 (16 MiB)"
        );
        assert_eq!(
            conn.query_text("PRAGMA journal_mode;", &[], 1).unwrap(),
            vec![vec![Some("delete".into())]]
        );
        assert_eq!(
            conn.query_text("PRAGMA synchronous;", &[], 1).unwrap(),
            vec![vec![Some("2".into())]]
        );

        // Warm up put/get statements, then verify repeated calls hit the cache without
        // growing the cached statement count.
        conn.put(b"k0", b"v0").unwrap();
        assert_eq!(conn.get(b"k0").unwrap().as_deref(), Some(b"v0".as_slice()));
        let (size_after_warmup, hits_before, misses_before) = conn.stmt_cache_stats_for_test();
        assert!(size_after_warmup > 0);

        for i in 1..=20u32 {
            let k = format!("k{i}");
            let v = format!("v{i}");
            conn.put(k.as_bytes(), v.as_bytes()).unwrap();
            assert_eq!(
                conn.get(k.as_bytes()).unwrap().as_deref(),
                Some(v.as_bytes())
            );
        }
        let (size_after_loop, hits_after, misses_after) = conn.stmt_cache_stats_for_test();
        assert_eq!(
            size_after_loop, size_after_warmup,
            "repeated queries must reuse cached statements without growing cache size"
        );
        assert!(
            hits_after >= hits_before + 40,
            "expected at least 40 cache hits, got {} -> {}",
            hits_before,
            hits_after
        );
        assert_eq!(
            misses_after, misses_before,
            "repeated queries must not incur additional cache misses"
        );

        // Trigger a SQLITE_CONSTRAINT error on a cached statement and verify the guard
        // resets and clears bindings so subsequent calls with the same SQL succeed.
        let strict_insert =
            "INSERT INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, ?2, 0)";
        conn.exec_with_text_params(strict_insert, &[(1, "dup-key"), (2, "\"first\"")])
            .unwrap();
        let dup_err = conn
            .exec_with_text_params(strict_insert, &[(1, "dup-key"), (2, "\"second\"")])
            .unwrap_err();
        assert!(
            matches!(dup_err, WasmSqliteError::Sqlite { .. }),
            "duplicate primary key must return a SQLite error, got: {dup_err:?}"
        );
        conn.exec_with_text_params(strict_insert, &[(1, "fresh-key"), (2, "\"ok\"")])
            .unwrap();
        assert_eq!(
            conn.query_text(
                "SELECT value_json FROM account_meta WHERE key = ?1",
                &[(1, "fresh-key")],
                1,
            )
            .unwrap(),
            vec![vec![Some("\"ok\"".into())]]
        );
    }

    // Dropping `conn` must finalize every cached statement before `sqlite3_close`,
    // removing `path` from `OPEN_DATABASES` so an immediate reopen succeeds.
    {
        let reopened = SqliteConn::open(&path, &key).unwrap();
        assert_eq!(
            reopened.get(b"k20").unwrap().as_deref(),
            Some(b"v20".as_slice())
        );
    }
    SqliteConn::delete_opfs_database(&path).unwrap();
}

#[wasm_bindgen_test]
async fn reopen_skips_rewrite_transaction_and_ddl_when_markers_present() {
    SqliteConn::initialize_opfs().await.unwrap();
    let path = format!("skip-rewrite-{}.db", uuid::Uuid::new_v4());
    let key = "56".repeat(32);

    // First open initializes the schema and stamps all markers.
    {
        let conn = SqliteConn::open(&path, &key).unwrap();
        assert!(
            conn.total_changes_for_test() > 0,
            "initial open must stamp generation and migration markers"
        );
    }

    // Second open sees existing unified tables + markers and performs zero writes.
    {
        let conn = SqliteConn::open(&path, &key).unwrap();
        assert_eq!(
            conn.total_changes_for_test(),
            0,
            "reopening an already-marked database must not perform write transactions"
        );
        // Even with query_only = ON, calling rewrite_legacy_space_uris when marked is a no-op.
        conn.exec_raw("PRAGMA query_only = ON;").unwrap();
        conn.rewrite_legacy_space_uris(0).unwrap();
    }

    SqliteConn::delete_opfs_database(&path).unwrap();
}

#[wasm_bindgen_test]
async fn labyrinth_state_prefix_bounds_and_index_range_scan() {
    use catbird_mls_web::sqlite_conn::{prefix_upper_bound_bytes, prefix_upper_bound_str};

    // Byte-level prefix upper bound edge cases (including trailing 0xFF carry and all-0xFF).
    assert_eq!(prefix_upper_bound_bytes(b"abc"), Some(b"abd".to_vec()));
    assert_eq!(prefix_upper_bound_bytes(b"a\xFF"), Some(b"b".to_vec()));
    assert_eq!(prefix_upper_bound_bytes(b"a\xFF\xFF"), Some(b"b".to_vec()));
    assert_eq!(prefix_upper_bound_bytes(b"\xFF\xFF"), None);
    assert_eq!(prefix_upper_bound_bytes(b""), None);

    // UTF-8 prefix upper bound edge cases (including surrogate skip and char::MAX carry).
    assert_eq!(
        prefix_upper_bound_str("native.message:cid:"),
        Some("native.message:cid;".to_string())
    );
    assert_eq!(prefix_upper_bound_str("a\u{10FFFF}"), Some("b".to_string()));
    assert_eq!(
        prefix_upper_bound_str("a\u{D7FF}"),
        Some("a\u{E000}".to_string())
    );
    assert_eq!(prefix_upper_bound_str("\u{10FFFF}\u{10FFFF}"), None);
    assert_eq!(prefix_upper_bound_str(""), None);

    SqliteConn::initialize_opfs().await.unwrap();
    let path = format!("prefix-scan-{}.db", uuid::Uuid::new_v4());
    let key = "78".repeat(32);

    {
        let conn = SqliteConn::open(&path, &key).unwrap();
        let prefix = "native.message:c1:";
        let upper = prefix_upper_bound_str(prefix).unwrap();

        conn.put_labyrinth_state("native.message:c1:m1", b"one", 1)
            .unwrap();
        conn.put_labyrinth_state("native.message:c1:m2", b"two", 1)
            .unwrap();
        // Adjacent keys outside the prefix must not match.
        conn.put_labyrinth_state("native.message:c1;", b"upper-bound", 1)
            .unwrap();
        conn.put_labyrinth_state("native.message:c2:m1", b"other-convo", 1)
            .unwrap();

        let matched = conn
            .query_text(
                "SELECT state_key FROM labyrinth_state WHERE state_key >= ?1 AND state_key < ?2 ORDER BY state_key ASC",
                &[(1, prefix), (2, &upper)],
                1,
            )
            .unwrap();
        assert_eq!(
            matched,
            vec![
                vec![Some("native.message:c1:m1".into())],
                vec![Some("native.message:c1:m2".into())],
            ]
        );

        let plan = conn
            .query_text(
                "EXPLAIN QUERY PLAN SELECT state_key, value_bytes FROM labyrinth_state WHERE state_key >= ?1 AND state_key < ?2",
                &[(1, prefix), (2, &upper)],
                4,
            )
            .unwrap();
        let detail = plan
            .iter()
            .filter_map(|r| r.get(3).and_then(|c| c.as_deref()))
            .collect::<Vec<_>>()
            .join(" | ");
        assert!(
            detail.contains("SEARCH labyrinth_state USING INDEX")
                || detail.contains("SEARCH labyrinth_state USING PRIMARY KEY"),
            "expected index range SEARCH for labyrinth_state prefix scan, got: {detail}"
        );
    }

    SqliteConn::delete_opfs_database(&path).unwrap();
}

#[wasm_bindgen_test]
async fn labyrinth_queue_clamps_negative_seq_migrates_legacy_rows_and_uses_order_index() {
    use catbird_mls::storage::LabyrinthQueueRow;

    SqliteConn::initialize_opfs().await.unwrap();
    let path = format!("queue-order-{}.db", uuid::Uuid::new_v4());
    let key = "9a".repeat(32);

    {
        let conn = SqliteConn::open(&path, &key).unwrap();
        for (item_id, cid, seq, created_at_ms) in [
            ("item-b", "c1", -5, 200),
            ("item-a", "c1", 0, 200),
            ("item-early", "c1", -1, 100),
            ("item-s2", "c1", 2, 50),
            ("item-s1", "c1", 1, 300),
            ("other-c2", "c2", -3, 150),
        ] {
            conn.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: item_id.into(),
                conversation_id: cid.into(),
                group_id_hex: "00".into(),
                seq,
                payload_bytes: b"{}".to_vec(),
                created_at_ms,
            })
            .unwrap();
        }

        // Per-conversation order: negative seq clamped to 0, tie-broken by created_at_ms then item_id.
        let c1_rows = conn.list_labyrinth_queue(Some("c1"), 100).unwrap();
        assert_eq!(
            c1_rows
                .iter()
                .map(|r| (r.item_id.as_str(), r.seq))
                .collect::<Vec<_>>(),
            vec![
                ("item-early", 0),
                ("item-a", 0),
                ("item-b", 0),
                ("item-s1", 1),
                ("item-s2", 2),
            ]
        );

        // Global order across conversations.
        let all_rows = conn.list_labyrinth_queue(None, 100).unwrap();
        assert_eq!(
            all_rows
                .iter()
                .map(|r| (r.item_id.as_str(), r.seq))
                .collect::<Vec<_>>(),
            vec![
                ("item-early", 0),
                ("other-c2", 0),
                ("item-a", 0),
                ("item-b", 0),
                ("item-s1", 1),
                ("item-s2", 2),
            ]
        );

        // Verify EXPLAIN QUERY PLAN uses the ordering indexes without a temp B-tree sort.
        for (sql, params) in [
            (
                "EXPLAIN QUERY PLAN SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms \
                 FROM labyrinth_queue WHERE conversation_id = ?1 ORDER BY seq ASC, created_at_ms ASC, item_id ASC LIMIT ?2",
                vec![(1, "c1"), (2, "10")],
            ),
            (
                "EXPLAIN QUERY PLAN SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms \
                 FROM labyrinth_queue ORDER BY seq ASC, created_at_ms ASC, item_id ASC LIMIT ?1",
                vec![(1, "10")],
            ),
        ] {
            let plan = conn.query_text(sql, &params, 4).unwrap();
            let detail = plan
                .iter()
                .filter_map(|r| r.get(3).and_then(|c| c.as_deref()))
                .collect::<Vec<_>>()
                .join(" | ");
            assert!(
                !detail.contains("USE TEMP B-TREE FOR ORDER BY"),
                "queue query must avoid temp B-tree sort, got: {detail}"
            );
            assert!(
                detail.contains("idx_labyrinth_queue_convo_order")
                    || detail.contains("idx_labyrinth_queue_global_order"),
                "queue query must use ordering index, got: {detail}"
            );
        }

        // Simulate a legacy pre-index DB with a negative seq row and no migration marker.
        conn.exec_raw(
            "DELETE FROM account_meta WHERE key = 'browser.labyrinth_queue_order_indexes_v1'; \
             DROP INDEX IF EXISTS idx_labyrinth_queue_convo_order; \
             DROP INDEX IF EXISTS idx_labyrinth_queue_global_order; \
             INSERT INTO labyrinth_queue(item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms) \
             VALUES('legacy-neg', 'c1', '00', -7, X'7b7d', 50);",
        )
        .unwrap();
    }

    // Reopening must normalize legacy seq < 0 to 0 and recreate the ordering indexes.
    {
        let conn = SqliteConn::open(&path, &key).unwrap();
        let c1_rows = conn.list_labyrinth_queue(Some("c1"), 100).unwrap();
        assert_eq!(c1_rows[0].item_id, "legacy-neg");
        assert_eq!(c1_rows[0].seq, 0);
    }

    SqliteConn::delete_opfs_database(&path).unwrap();
}

#[wasm_bindgen_test]
async fn batched_erasure_deletes_over_500_rows_without_polluting_stmt_cache() {
    use catbird_mls::client::deletion_authority::{AppliedAccountDeletion, StoredAccountDeletion};
    use catbird_mls::storage::{LabyrinthQueueRow, MessageRow};
    use serde_json::json;

    SqliteConn::initialize_opfs().await.unwrap();
    let path = format!("batched-erasure-{}.db", uuid::Uuid::new_v4());
    let key = "bc".repeat(32);

    {
        let db = WasmAccountDb::new(SqliteConn::open(&path, &key).unwrap());
        let sender = "did:plc:bulkerasure";
        let cid = "bulk-convo";
        let covered_count: i64 = 550;
        let uncovered_count: i64 = 5;

        let applied = AppliedAccountDeletion {
            seq: covered_count + 1,
            signed_at_ms: 1_000_000,
            operation_id: "bulk-op".into(),
            actor_device_id: Some("phone".into()),
        };
        let cutoff = applied.purge_bound_ms();
        let marker = StoredAccountDeletion::Signed(applied);

        // Warm up the static queries used by purge_covered_account_data on an empty convo.
        db.write_tx(|tx| tx.purge_covered_account_data("empty-convo", sender, &marker))
            .unwrap();

        db.write_tx(|tx| -> Result<(), MLSError> {
            for seq in 1..=(covered_count + uncovered_count) {
                let id = format!("msg-{seq:04}");
                let issued = if seq <= covered_count {
                    cutoff
                } else {
                    cutoff + 10
                };
                let receipt = json!({
                    "sender_device_did_url": format!("{sender}#phone"),
                    "seq": seq,
                    "issued_at_ms": issued,
                })
                .to_string();
                let evidence = json!({
                    "labyrinth_frame_json": "frame",
                    "sequencer_receipt_json": receipt,
                    "sender_did": sender,
                    "created_at_ms": 1,
                });
                let evidence_bytes = serde_json::to_vec(&evidence)?;
                tx.insert_message(&MessageRow {
                    message_id: id.clone(),
                    conversation_id: cid.into(),
                    group_id: vec![1, 2, 3],
                    epoch: 1,
                    seq,
                    sender_did: sender.into(),
                    sender_device_id: "phone".into(),
                    plaintext_json: "hi".into(),
                    created_at_ms: 1,
                    is_own: false,
                })?;
                tx.put_labyrinth_state(&format!("native.message:{cid}:{id}"), &evidence_bytes, 1)?;
                tx.put_labyrinth_state(
                    &catbird_mls::client::chat_wire::unavailable_message_key(cid, &id),
                    b"{}",
                    1,
                )?;
                tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                    item_id: id,
                    conversation_id: cid.into(),
                    group_id_hex: "010203".into(),
                    seq,
                    payload_bytes: evidence_bytes,
                    created_at_ms: 1,
                })?;
            }
            Ok(())
        })
        .unwrap();

        let (cache_size_before, _, _) = db.backend().stmt_cache_stats_for_test();
        db.write_tx(|tx| tx.purge_covered_account_data(cid, sender, &marker))
            .unwrap();

        let (cache_size_after, _, _) = db.backend().stmt_cache_stats_for_test();
        assert_eq!(
            cache_size_after, cache_size_before,
            "dynamic IN (...) batch deletes must bypass stmt_cache"
        );

        let conn = db.backend();
        let remaining_messages = conn.list_messages(cid, None, 1000).unwrap();
        assert_eq!(remaining_messages.len(), uncovered_count as usize);
        assert!(remaining_messages.iter().all(|m| m.seq > covered_count));

        let remaining_queue = conn.list_labyrinth_queue(Some(cid), 1000).unwrap();
        assert_eq!(remaining_queue.len(), uncovered_count as usize);
        assert!(remaining_queue.iter().all(|q| q.seq > covered_count));

        for seq in 1..=covered_count {
            let id = format!("msg-{seq:04}");
            assert!(
                conn.get_labyrinth_state(&format!("native.message:{cid}:{id}"))
                    .unwrap()
                    .is_none(),
                "covered evidence {id} must be deleted"
            );
            assert!(
                conn.get_labyrinth_state(&catbird_mls::client::chat_wire::unavailable_message_key(
                    cid, &id
                ))
                .unwrap()
                .is_none(),
                "covered unavailable marker {id} must be deleted"
            );
        }
        for seq in (covered_count + 1)..=(covered_count + uncovered_count) {
            let id = format!("msg-{seq:04}");
            assert!(
                conn.get_labyrinth_state(&format!("native.message:{cid}:{id}"))
                    .unwrap()
                    .is_some(),
                "uncovered evidence {id} must be retained"
            );
        }
    }

    SqliteConn::delete_opfs_database(&path).unwrap();
}

#[wasm_bindgen_test]
async fn close_clears_auth_public_api_and_allows_clean_reopen() {
    use catbird_mls_web::{catbird_mls_check_opt_in_status, WasmMlsClient};

    SqliteConn::initialize_opfs().await.unwrap();
    let db_path = format!("logout-close-{}.db", uuid::Uuid::new_v4());
    let key = "ef".repeat(32);
    let account_did = "did:plc:logoutclosetestabcdefg23";
    let device_id = uuid::Uuid::new_v4().to_string();
    let home_ds_did = "did:web:chat.catbird.blue";
    let home_ds_endpoint = "https://chat.catbird.blue";
    let pds_endpoint = "https://pds.example";

    let mut client = WasmMlsClient::open_with_db_path_async(
        account_did.into(),
        device_id.clone(),
        home_ds_did.into(),
        home_ds_endpoint.into(),
        pds_endpoint.into(),
        key.clone(),
        &db_path,
    )
    .await
    .unwrap();

    // Inject and rotate bearer token while keeping the active session open.
    client.set_auth_token(Some("initial-session-token".into()));
    client.set_auth_token(Some("rotated-session-token".into()));
    client.list_conversations(None, 10).unwrap();

    // Closing the client must clear auth_token, petrel_auth, OTC state, PUBLIC_API_STATE, and DB.
    client.close();

    // Closed handle rejects DB operations.
    let closed_err = client
        .list_conversations(None, 10)
        .expect_err("closed client must reject DB reads");
    assert!(
        catbird_mls_web::wasm_error::js_error_diagnostic(&closed_err).contains("closed"),
        "expected closed error, got: {closed_err:?}"
    );

    // Public API state was also cleared by `close()`.
    let dids = js_sys::Array::new();
    dids.push(&"did:plc:bob".into());
    let opt_in_err = catbird_mls_check_opt_in_status(dids)
        .await
        .expect_err("expected Not authenticated after WasmMlsClient::close");
    assert!(
        catbird_mls_web::wasm_error::js_error_diagnostic(&opt_in_err).contains("Not authenticated"),
        "expected Not authenticated error, got: {opt_in_err:?}"
    );

    // Reopening the exact same DB path succeeds immediately (OPEN_DATABASES entry was removed).
    let mut reopened = WasmMlsClient::open_with_db_path_async(
        account_did.into(),
        device_id,
        home_ds_did.into(),
        home_ds_endpoint.into(),
        pds_endpoint.into(),
        key,
        &db_path,
    )
    .await
    .unwrap();
    reopened.set_auth_token(Some("fresh-login-token".into()));
    reopened.list_conversations(None, 10).unwrap();
    reopened.close();

    SqliteConn::delete_opfs_database(&db_path).unwrap();
}

#[wasm_bindgen_test]
fn sqlite_conn_exec_and_query_helpers_cover_bindings_blobs_and_errors() {
    let conn = SqliteConn::open_in_memory(&"bc".repeat(32)).unwrap();
    conn.exec_raw(
        "CREATE TABLE helper_test (
            id TEXT PRIMARY KEY,
            label TEXT,
            count INTEGER,
            payload BLOB
        )",
    )
    .unwrap();

    // 1. Exercise all four execute methods with text, integer, and BLOB bindings.
    conn.exec_with_text_params(
        "INSERT INTO helper_test (id, label, count, payload) VALUES (?1, ?2, 10, NULL)",
        &[(1, "text-only"), (2, "alpha")],
    )
    .unwrap();
    conn.exec_with_mixed_params(
        "INSERT INTO helper_test (id, label, count, payload) VALUES (?1, ?2, ?3, X'')",
        &[(1, "mixed-empty-blob"), (2, "beta")],
        &[(3, -42)],
    )
    .unwrap();
    conn.exec_with_text_and_blob_params(
        "INSERT INTO helper_test (id, label, count, payload) VALUES (?1, NULL, 30, ?2)",
        &[(1, "text-blob-null-label")],
        &[(2, b"\x00\x01\x02\xff")],
    )
    .unwrap();
    conn.exec_with_text_int_blob_params(
        "INSERT INTO helper_test (id, label, count, payload) VALUES (?1, ?2, ?3, ?4)",
        &[(1, "all-types"), (2, "gamma")],
        &[(3, 9_007_199_254_740_991)],
        &[(4, b"payload-bytes")],
    )
    .unwrap();

    // 2. query_text & query_text_mixed: NULL and non-NULL text + integer filtering.
    assert_eq!(
        conn.query_text(
            "SELECT id, label, count FROM helper_test WHERE id = ?1",
            &[(1, "text-blob-null-label")],
            3,
        )
        .unwrap(),
        vec![vec![
            Some("text-blob-null-label".into()),
            None,
            Some("30".into()),
        ]]
    );
    assert_eq!(
        conn.query_text_mixed(
            "SELECT id, label, count FROM helper_test WHERE label = ?1 AND count = ?2",
            &[(1, "beta")],
            &[(2, -42)],
            3,
        )
        .unwrap(),
        vec![vec![
            Some("mixed-empty-blob".into()),
            Some("beta".into()),
            Some("-42".into()),
        ]]
    );

    // 3. query_text_int_blob vs query_blob semantics for NULL, empty, non-empty, and missing rows.
    let heterogenous = conn
        .query_text_int_blob(
            "SELECT id, label, payload FROM helper_test WHERE count >= ?1 ORDER BY id ASC",
            &[],
            &[(1, -100)],
            3,
            &[2],
        )
        .unwrap();
    assert_eq!(
        heterogenous,
        vec![
            vec![
                (Some("all-types".into()), None),
                (Some("gamma".into()), None),
                (None, Some(b"payload-bytes".to_vec())),
            ],
            vec![
                (Some("mixed-empty-blob".into()), None),
                (Some("beta".into()), None),
                // Zero-length BLOB maps to (None, None) in query_text_int_blob.
                (None, None),
            ],
            vec![
                (Some("text-blob-null-label".into()), None),
                (None, None),
                (None, Some(b"\x00\x01\x02\xff".to_vec())),
            ],
            vec![
                (Some("text-only".into()), None),
                (Some("alpha".into()), None),
                // SQL NULL BLOB maps to (None, None) in query_text_int_blob.
                (None, None),
            ],
        ]
    );

    // query_blob returns Ok(Some(Vec::new())) for NULL or zero-length BLOBs and Ok(None) when absent.
    assert_eq!(
        conn.query_blob(
            "SELECT payload FROM helper_test WHERE id = ?1",
            &[(1, "all-types")],
        )
        .unwrap(),
        Some(b"payload-bytes".to_vec())
    );
    assert_eq!(
        conn.query_blob(
            "SELECT payload FROM helper_test WHERE id = ?1",
            &[(1, "text-only")],
        )
        .unwrap(),
        Some(Vec::new())
    );
    assert_eq!(
        conn.query_blob(
            "SELECT payload FROM helper_test WHERE id = ?1",
            &[(1, "mixed-empty-blob")],
        )
        .unwrap(),
        Some(Vec::new())
    );
    assert_eq!(
        conn.query_blob(
            "SELECT payload FROM helper_test WHERE id = ?1",
            &[(1, "does-not-exist")],
        )
        .unwrap(),
        None
    );

    // 4. Early error handling: invalid SQL, embedded NUL bytes, bad bind index, and col_count range.
    assert!(matches!(
        conn.exec_with_text_params("NOT VALID SQL", &[]),
        Err(WasmSqliteError::Sqlite { .. })
    ));
    assert!(matches!(
        conn.query_blob("SELECT * FROM missing_table WHERE id = ?1", &[(1, "a")]),
        Err(WasmSqliteError::Sqlite { .. })
    ));
    assert!(matches!(
        conn.exec_with_text_params("SELECT 1\0", &[]),
        Err(WasmSqliteError::Serialization(_))
    ));
    assert!(matches!(
        conn.exec_with_text_params(
            "INSERT INTO helper_test (id) VALUES (?1)",
            &[(1, "bad\0value")],
        ),
        Err(WasmSqliteError::Serialization(_))
    ));
    assert!(matches!(
        conn.exec_with_mixed_params("SELECT ?1", &[], &[(99, 1)]),
        Err(WasmSqliteError::Sqlite { .. })
    ));
    // sqlite_col_idx(col_count) must run before sqlite3_prepare_v2 (SQLITE_RANGE = 25).
    assert!(matches!(
        conn.query_text("NOT VALID SQL", &[], usize::MAX),
        Err(WasmSqliteError::Sqlite { code: 25, .. })
    ));
    assert!(matches!(
        conn.query_text_mixed("NOT VALID SQL", &[], &[], usize::MAX),
        Err(WasmSqliteError::Sqlite { code: 25, .. })
    ));
    assert!(matches!(
        conn.query_text_int_blob("NOT VALID SQL", &[], &[], usize::MAX, &[]),
        Err(WasmSqliteError::Sqlite { code: 25, .. })
    ));
}

#[wasm_bindgen_test]
async fn opfs_quota_exceeded_rolls_back_atomically_and_surfaces_typed_non_retryable_payload() {
    use catbird_mls_web::sqlite_conn::{
        arm_opfs_init_failure_for_test, arm_opfs_quota_exceeded_for_test,
        clear_opfs_init_failure_for_test, clear_opfs_quota_exceeded_for_test,
    };
    use catbird_mls_web::{OpfsErrorKind, WasmErrorCategory, WasmErrorPayload, WasmRecoveryAction};

    // 1. QuotaExceededError during OPFS initialization releases the owner lock and surfaces OpfsQuotaExceeded.
    arm_opfs_init_failure_for_test("quota_exceeded");
    let init_err = SqliteConn::initialize_opfs()
        .await
        .expect_err("injected quota failure during OPFS initialization");
    clear_opfs_init_failure_for_test();
    let init_payload = WasmErrorPayload::from(&init_err);
    assert_eq!(init_payload.code, "OpfsQuotaExceeded");
    assert_eq!(init_payload.category, WasmErrorCategory::Storage);
    assert_eq!(
        init_payload.recovery_action,
        WasmRecoveryAction::CheckStorage
    );
    assert!(!init_payload.retryable);

    // 2. Subsequent initialization succeeds cleanly because the Web Lock was released on quota failure.
    SqliteConn::initialize_opfs().await.unwrap();
    let path = format!("quota-exceeded-{}.db", uuid::Uuid::new_v4());
    let key = "9a".repeat(32);
    let conn = Rc::new(SqliteConn::open(&path, &key).unwrap());
    let db = WasmAccountDb::new(Rc::clone(&conn));

    // Seed baseline committed data that must survive a full-disk write failure unscathed.
    db.write_tx(|tx| {
        tx.put_account_meta("baseline_key", "intact_before_quota_exhaustion", 100)?;
        Ok(())
    })
    .unwrap();
    conn.put(b"openmls_seed", b"committed_key_material")
        .unwrap();

    // 3. Arm OPFS VFS quota exhaustion (`SQLITE_FULL`, matching sqlite-wasm-vfs on DOMException QuotaExceededError).
    struct ClearQuotaFaultGuard;
    impl Drop for ClearQuotaFaultGuard {
        fn drop(&mut self) {
            clear_opfs_quota_exceeded_for_test();
        }
    }
    let _guard = ClearQuotaFaultGuard;
    arm_opfs_quota_exceeded_for_test(0);

    let full_sqlite_err = conn
        .transaction(|| {
            conn.put(b"openmls_seed", &vec![b'Z'; 16 * 1024])?;
            conn.put(b"overflow_blob", &vec![b'Q'; 32 * 1024])
        })
        .expect_err("OPFS write under exhausted quota must fail cleanly");
    assert!(
        matches!(
            &full_sqlite_err,
            WasmSqliteError::Sqlite {
                opfs_kind: Some(OpfsErrorKind::OpfsQuotaExceeded),
                ..
            }
        ),
        "expected OpfsQuotaExceeded kind, got {full_sqlite_err:?}"
    );
    let direct_payload = WasmErrorPayload::from(&full_sqlite_err);
    assert_eq!(direct_payload.code, "OpfsQuotaExceeded");
    assert_eq!(direct_payload.category, WasmErrorCategory::Storage);
    assert_eq!(
        direct_payload.recovery_action,
        WasmRecoveryAction::CheckStorage
    );
    assert!(!direct_payload.retryable);

    // 4. Verify WasmAccountDb::write_tx (`MLSError::Internal`) also surfaces OpfsQuotaExceeded across WASM boundary.
    let mls_err: MLSError = db
        .write_tx(|tx| {
            tx.put_account_meta("baseline_key", &"overwrite".repeat(4096), 200)?;
            Ok(())
        })
        .expect_err("WasmAccountDb write_tx under exhausted quota must fail");
    let mls_payload = WasmErrorPayload::from(&mls_err);
    assert_eq!(mls_payload.code, "OpfsQuotaExceeded");
    assert_eq!(mls_payload.category, WasmErrorCategory::Storage);
    assert_eq!(
        mls_payload.recovery_action,
        WasmRecoveryAction::CheckStorage
    );
    assert!(!mls_payload.retryable);

    // 5. Clear quota fault and verify zero silent corruption (rollback preserved baseline rows; reopen succeeds).
    clear_opfs_quota_exceeded_for_test();
    assert_eq!(
        db.backend()
            .get_account_meta("baseline_key")
            .unwrap()
            .as_deref(),
        Some("intact_before_quota_exhaustion")
    );
    assert_eq!(
        conn.get(b"openmls_seed").unwrap().as_deref(),
        Some(b"committed_key_material".as_slice())
    );
    assert_eq!(conn.get(b"overflow_blob").unwrap(), None);

    drop(db);
    drop(conn);
    let reopened = SqliteConn::open(&path, &key).unwrap();
    assert_eq!(
        reopened
            .get_account_meta("baseline_key")
            .unwrap()
            .as_deref(),
        Some("intact_before_quota_exhaustion")
    );
    assert_eq!(
        reopened.get(b"openmls_seed").unwrap().as_deref(),
        Some(b"committed_key_material".as_slice())
    );
    drop(reopened);
    SqliteConn::delete_opfs_database(&path).unwrap();
}

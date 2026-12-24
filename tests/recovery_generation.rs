//! Browser databases written by earlier builds can hold a recovery generation above
//! `Number.MAX_SAFE_INTEGER`. JavaScript cannot represent it, so every export that returns the
//! backup status failed, including the ones that carry a replacement recovery code.
#![cfg(target_arch = "wasm32")]

use catbird_mls::client::LabyrinthBackupStatus;
use catbird_mls::storage::driver_wasm::{WasmAccountDb, WasmSqlBackend as _};
use catbird_mls_web::{SqliteConn, WasmMlsClient};
use serde_json::{json, Value};
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const DID: &str = "did:plc:recoverygeneration";
const DEVICE: &str = "00000000-0000-4000-8000-000000000901";
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

async fn open(path: &str) -> WasmMlsClient {
    WasmMlsClient::open_with_db_path_async(
        DID.into(),
        DEVICE.into(),
        "did:web:ds.catbird.test".into(),
        "https://ds.catbird.test".into(),
        "https://pds.catbird.test".into(),
        "ab".repeat(32),
        path,
    )
    .await
    .unwrap()
}

/// Stores a backup status with `generation`, as an earlier build would have left it.
fn store_generation(path: &str, generation: u64) {
    let db = WasmAccountDb::new(SqliteConn::open(path, &"ab".repeat(32)).unwrap());
    let status = json!({
        "backup_enabled": true,
        "archive_established": true,
        "mailbox_space_uri": format!("at:space/{DID}/blue.catbird.partridge.mailbox/self"),
        "has_recovery_code": true,
        "has_passkey_prf": false,
        "recovery_needs_attention": true,
        "recovery_generation": generation,
        "epoch_seq": 3,
        "active_device_ids": [DEVICE],
        "recovery_method_stale": false,
        "rotation_exclusions": [],
        "pending_directory_epoch": null,
    });
    db.write_tx(|tx| {
        tx.put_labyrinth_state("status_json", &serde_json::to_vec(&status).unwrap(), 1)?;
        tx.put_labyrinth_state(
            "recovery_generation_high_water",
            &serde_json::to_vec(&generation).unwrap(),
            1,
        )
    })
    .unwrap();
}

fn stored_high_water(path: &str) -> u64 {
    let conn = SqliteConn::open(path, &"ab".repeat(32)).unwrap();
    let raw = conn
        .get_labyrinth_state("recovery_generation_high_water")
        .unwrap()
        .unwrap();
    serde_json::from_slice::<Value>(&raw)
        .unwrap()
        .as_u64()
        .unwrap()
}

fn status(client: &WasmMlsClient) -> LabyrinthBackupStatus {
    serde_wasm_bindgen::from_value(
        client
            .labyrinth_status()
            .expect("status reaches JavaScript"),
    )
    .unwrap()
}

#[wasm_bindgen_test]
async fn opening_replaces_a_stored_generation_javascript_cannot_represent() {
    let path = format!("recovery-generation-{}.db", uuid::Uuid::new_v4());
    drop(open(&path).await);
    let oversized = (1u64 << 62) + 7;
    store_generation(&path, oversized);

    let client = open(&path).await;
    let repaired = status(&client);
    assert!((1..=MAX_SAFE_INTEGER).contains(&repaired.recovery_generation));
    // The reminder to save a new code and the rest of the status survive.
    assert!(repaired.recovery_needs_attention);
    assert!(repaired.has_recovery_code);
    assert_eq!(repaired.epoch_seq, 3);
    assert!(client.acknowledge_recovery_generation(oversized).is_err());
    drop(client);
    assert_eq!(stored_high_water(&path), repaired.recovery_generation);

    // Opening again changes nothing, and the repaired receipt can be acknowledged.
    let client = open(&path).await;
    assert_eq!(
        status(&client).recovery_generation,
        repaired.recovery_generation
    );
    client
        .acknowledge_recovery_generation(repaired.recovery_generation)
        .unwrap();
    assert!(!status(&client).recovery_needs_attention);
    drop(client);
    let _ = SqliteConn::delete_opfs_database(&path);
}

#[wasm_bindgen_test]
async fn opening_keeps_a_generation_javascript_can_represent() {
    let path = format!("recovery-generation-{}.db", uuid::Uuid::new_v4());
    drop(open(&path).await);
    store_generation(&path, MAX_SAFE_INTEGER);
    let client = open(&path).await;
    assert_eq!(status(&client).recovery_generation, MAX_SAFE_INTEGER);
    drop(client);
    let _ = SqliteConn::delete_opfs_database(&path);
}

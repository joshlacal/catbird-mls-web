//! Browser WASM `opfs_sector512_vfs` torn-512B-sector & `worker.terminate()` recovery torture
//! (`Verification v2 §5.1`, `ctl #260`).
//!
//! Exercises real Firefox dedicated Web Workers over encrypted OPFS (`multipleciphers-opfs-sahpool-mc`
//! backed by `opfs_sector512_vfs`, `xSectorSize = 512`, ChaCha20, `PRAGMA journal_mode = DELETE`,
//! `PRAGMA synchronous = FULL`):
//! 1. Worker #1 commits 80 × 32-KiB baseline rows (`I8` durability via `ensure_durable()`), then
//!    commits a distinct durability canary row and runs `ensure_durable()` again.
//! 2. Worker #1 arms `opfs_sector512_vfs` to tear the `ordinal`-th `>= 512 B` `SyncAccessHandle`
//!    `xWrite` after flushing ONLY a partial `257 B` sub-sector (without `flush()`), then begins
//!    an `IMMEDIATE` transaction with `PRAGMA cache_size = 4; PRAGMA cache_spill = ON;` mutating
//!    30 rows until the torn 257-byte sector write fires and fences all subsequent writes/rollbacks.
//! 3. Main page immediately calls `worker.terminate()` (zero Rust `Drop`, zero `sqlite3_close`).
//! 4. Fresh Worker #2 verifies the hot rollback journal survived on OPFS, reopens `SqliteConn::open`
//!    on the first try (zero retries on corruption), asserts the hot journal was replayed and
//!    unlinked, asserts `PRAGMA integrity_check == "ok"`, asserts all 80 baseline rows + the `I8`
//!    durability canary match byte-for-byte (zero uncommitted mutation leaked, zero committed data
//!    lost), and confirms post-recovery writes succeed durably.
#![cfg(target_arch = "wasm32")]

use std::cell::RefCell;

use catbird_mls_web::sqlite_conn::{
    arm_opfs_torn_sector_write_for_test, clear_opfs_torn_sector_fault_for_test,
    opfs_torn_sector_info_for_test,
};
use catbird_mls_web::{SqliteConn, WasmSqliteError, WasmSqliteStorage};
use rsqlite_vfs::VfsFilesManager;
use sqlite_wasm_rs::{SQLITE_OK, SQLITE_OPEN_MAIN_DB, SQLITE_OPEN_MAIN_JOURNAL};
use wasm_bindgen::{prelude::wasm_bindgen, JsCast, JsValue};
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

const BASELINE_ROWS: usize = 80;
const MUTATED_ROWS: usize = 30;
const VALUE_LEN: usize = 32 * 1024;
const PARTIAL_SECTOR_BYTES: usize = 257;

thread_local! {
    static HELD_TORN_CONN: RefCell<Option<SqliteConn>> = const { RefCell::new(None) };
}

fn row_key(index: usize) -> Vec<u8> {
    format!("torn-sector-row-{index:04}").into_bytes()
}

fn baseline_payload(index: usize) -> Vec<u8> {
    let mut out = vec![0u8; VALUE_LEN];
    let seed = (index as u32).wrapping_mul(0x85EB_CA6B) ^ 0x517C_C1B7;
    for (offset, byte) in out.iter_mut().enumerate() {
        let mix = seed
            .wrapping_add(offset as u32)
            .rotate_left(((offset ^ index) & 15) as u32);
        *byte = (mix ^ (mix >> 16)) as u8;
    }
    out
}

fn mutated_payload(index: usize) -> Vec<u8> {
    let mut out = baseline_payload(index);
    for byte in &mut out {
        *byte ^= 0xA5;
    }
    out
}

fn canary_key(cycle: u32) -> Vec<u8> {
    format!("i8-durable-canary-cycle-{cycle}").into_bytes()
}

fn canary_val(cycle: u32) -> Vec<u8> {
    format!("committed-before-tear-cycle-{cycle}").into_bytes()
}

#[wasm_bindgen]
pub async fn opfs_torn_worker_stage_and_tear(
    db_path: String,
    key_hex: String,
    ordinal: u32,
    target_open_mask: i32,
    cycle: u32,
) -> Result<JsValue, JsValue> {
    clear_opfs_torn_sector_fault_for_test();
    SqliteConn::initialize_opfs()
        .await
        .map_err(|err| JsValue::from_str(&format!("init_opfs: {err}")))?;
    let pool = sqlite_wasm_vfs::sahpool::install::<sqlite_wasm_rs::WasmOsCallback>(
        &sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfg::default(),
        false,
    )
    .await
    .map_err(|err| JsValue::from_str(&format!("pool_install: {err}")))?;

    let conn = SqliteConn::open(&db_path, &key_hex)
        .map_err(|err| JsValue::from_str(&format!("open: {err}")))?;
    WasmSqliteStorage::ensure_schema(&conn)
        .map_err(|err| JsValue::from_str(&format!("ensure_schema: {err}")))?;

    let journal_mode = conn
        .query_text("PRAGMA journal_mode;", &[], 1)
        .map_err(|err| JsValue::from_str(&format!("journal_mode: {err}")))?;
    if journal_mode != vec![vec![Some("delete".to_string())]] {
        return Err(JsValue::from_str(&format!(
            "unexpected journal_mode: {journal_mode:?}"
        )));
    }

    // Cycle 1 seeds all 80 baseline rows; subsequent cycles verify prior baseline + commit a fresh
    // I8 durability canary before arming the torn-sector write.
    if cycle == 1 {
        conn.transaction(|| -> Result<(), WasmSqliteError> {
            for idx in 0..BASELINE_ROWS {
                conn.put(&row_key(idx), &baseline_payload(idx))?;
            }
            Ok(())
        })
        .map_err(|err| JsValue::from_str(&format!("baseline_commit: {err}")))?;
    }
    conn.transaction(|| conn.put(&canary_key(cycle), &canary_val(cycle)))
        .map_err(|err| JsValue::from_str(&format!("canary_commit({cycle}): {err}")))?;
    conn.ensure_durable()
        .map_err(|err| JsValue::from_str(&format!("ensure_durable({cycle}): {err}")))?;

    // Force dirty pages to spill into the encrypted OPFS DB while arming a 257-byte torn
    // 512B-sector write inside `opfs_sector512_vfs::io_write` without calling `flush()`.
    conn.exec_raw("PRAGMA cache_size = 4; PRAGMA cache_spill = ON;")
        .map_err(|err| JsValue::from_str(&format!("cache_spill_pragma: {err}")))?;
    conn.exec_raw("BEGIN IMMEDIATE;")
        .map_err(|err| JsValue::from_str(&format!("begin_immediate: {err}")))?;

    arm_opfs_torn_sector_write_for_test(ordinal, PARTIAL_SECTOR_BYTES, target_open_mask);

    let mut tear_error_observed = false;
    let mut writes_attempted = 0usize;
    for idx in 0..MUTATED_ROWS {
        writes_attempted += 1;
        if conn.put(&row_key(idx), &mutated_payload(idx)).is_err() {
            tear_error_observed = true;
            break;
        }
    }
    if !tear_error_observed {
        // Trigger commit spill if all puts stayed in cache before ordinal fired.
        if conn.exec_raw("COMMIT;").is_err() {
            tear_error_observed = true;
        }
    }

    let (fired, fired_partial_rc, fired_flags, fired_offset, fired_amt) =
        opfs_torn_sector_info_for_test();
    if !fired || fired_partial_rc != SQLITE_OK || !tear_error_observed {
        return Err(JsValue::from_str(&format!(
            "torn-sector fault did not fire cleanly on ordinal={ordinal} mask={target_open_mask:#x} (fired={fired}, partial_rc={fired_partial_rc}, tear_err={tear_error_observed}, writes={writes_attempted})"
        )));
    }

    let journal_name = format!("{db_path}-journal");
    let has_journal = pool
        .contains(&journal_name)
        .map_err(|err| JsValue::from_str(&format!("pool.contains(journal): {err}")))?;
    if !has_journal {
        return Err(JsValue::from_str(
            "expected hot rollback journal on OPFS after mid-write 257B torn sector",
        ));
    }

    // Hold the handle open across postMessage so `worker.terminate()` kills Worker #1 with
    // zero Rust Drop or sqlite3_close.
    HELD_TORN_CONN.with(|slot| {
        *slot.borrow_mut() = Some(conn);
    });

    Ok(JsValue::from_str(
        &serde_json::json!({
            "cycle": cycle,
            "ordinal": ordinal,
            "target_open_mask": target_open_mask,
            "partial_sector_bytes": PARTIAL_SECTOR_BYTES,
            "torn_sector_fired": fired,
            "fired_partial_rc": fired_partial_rc,
            "fired_flags": fired_flags,
            "fired_offset": fired_offset,
            "fired_amt": fired_amt,
            "writes_attempted": writes_attempted,
            "hot_journal_present_before_kill": has_journal,
        })
        .to_string(),
    ))
}

#[wasm_bindgen]
pub async fn opfs_torn_worker_reopen_and_verify(
    db_path: String,
    key_hex: String,
    expect_unlink_on_open: bool,
    cycle: u32,
) -> Result<JsValue, JsValue> {
    clear_opfs_torn_sector_fault_for_test();
    SqliteConn::initialize_opfs()
        .await
        .map_err(|err| JsValue::from_str(&format!("TransientInit:{err}")))?;
    let pool = sqlite_wasm_vfs::sahpool::install::<sqlite_wasm_rs::WasmOsCallback>(
        &sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfg::default(),
        false,
    )
    .await
    .map_err(|err| JsValue::from_str(&format!("TransientInit:{err}")))?;

    let journal_name = format!("{db_path}-journal");
    let had_hot_journal_before_open = pool
        .contains(&journal_name)
        .map_err(|err| JsValue::from_str(&format!("pool.contains pre-open: {err}")))?;
    if !had_hot_journal_before_open {
        return Err(JsValue::from_str(
            "hot rollback journal missing before reopen after torn-sector worker.terminate()",
        ));
    }

    // Must recover cleanly on first open with zero corruption.
    let conn = SqliteConn::open(&db_path, &key_hex)
        .map_err(|err| JsValue::from_str(&format!("ReopenCorrupt: {err}")))?;

    let journal_remains_after_open = pool
        .contains(&journal_name)
        .map_err(|err| JsValue::from_str(&format!("pool.contains post-open: {err}")))?;
    // Whenever chunk 1 has already synced `aJournalMagic` (MAIN_DB tear or post-spill chunk-2+
    // MAIN_JOURNAL tear), SQLite MUST run `pagerPlayback` and unlink the hot journal immediately
    // on `SqliteConn::open`. For a pre-sync chunk-1 MAIN_JOURNAL tear (offset 0 still zeroed),
    // `hasHotJournal()` treats the journal as cold and unlinks it on the next write transaction.
    if expect_unlink_on_open && journal_remains_after_open {
        return Err(JsValue::from_str(
            "hot rollback journal still present after reopen; pagerPlayback failed to replay/unlink journal",
        ));
    }

    let integrity = conn
        .query_text("PRAGMA integrity_check;", &[], 1)
        .map_err(|err| JsValue::from_str(&format!("integrity_check: {err}")))?;
    if integrity != vec![vec![Some("ok".to_string())]] {
        return Err(JsValue::from_str(&format!(
            "PRAGMA integrity_check failed: {integrity:?}"
        )));
    }

    let total_rows = conn
        .kv_count_all_rows()
        .map_err(|err| JsValue::from_str(&format!("kv_count_all_rows: {err}")))?;
    let expected_rows = BASELINE_ROWS + cycle as usize;
    if total_rows != expected_rows {
        return Err(JsValue::from_str(&format!(
            "expected {expected_rows} total rows after torn-sector recovery, got {total_rows}"
        )));
    }

    // Verify all 80 baseline rows survived byte-for-byte with zero uncommitted mutation leak.
    for idx in 0..BASELINE_ROWS {
        let actual = conn
            .get(&row_key(idx))
            .map_err(|err| JsValue::from_str(&format!("get({idx}): {err}")))?
            .ok_or_else(|| JsValue::from_str(&format!("missing baseline row {idx}")))?;
        let expected = baseline_payload(idx);
        if actual != expected {
            return Err(JsValue::from_str(&format!(
                "row {idx} corrupted or leaked uncommitted write after torn-sector recovery"
            )));
        }
    }

    // Verify every previously committed I8 durability canary survived intact.
    for c in 1..=cycle {
        let got = conn
            .get(&canary_key(c))
            .map_err(|err| JsValue::from_str(&format!("get canary({c}): {err}")))?
            .ok_or_else(|| {
                JsValue::from_str(&format!("I8 violation: missing durable canary {c}"))
            })?;
        if got != canary_val(c) {
            return Err(JsValue::from_str(&format!(
                "I8 violation: canary {c} payload mismatch"
            )));
        }
    }

    // Confirm post-recovery writeability & durability, and verify zero leftover journal slot.
    conn.transaction(|| conn.put(b"post-torn-recovery-check", b"ok"))
        .map_err(|err| JsValue::from_str(&format!("post_recovery_write: {err}")))?;
    conn.ensure_durable()
        .map_err(|err| JsValue::from_str(&format!("post_recovery_durable: {err}")))?;
    conn.remove(b"post-torn-recovery-check")
        .map_err(|err| JsValue::from_str(&format!("post_recovery_cleanup: {err}")))?;
    let journal_remains_after_write = pool
        .contains(&journal_name)
        .map_err(|err| JsValue::from_str(&format!("pool.contains post-write: {err}")))?;
    if journal_remains_after_write {
        return Err(JsValue::from_str(
            "rollback journal slot still leaked in SAH pool after post-recovery commit",
        ));
    }
    drop(conn);

    Ok(JsValue::from_str(
        &serde_json::json!({
            "cycle": cycle,
            "had_hot_journal_before_open": had_hot_journal_before_open,
            "journal_remains_after_open": journal_remains_after_open,
            "journal_remains_after_write": journal_remains_after_write,
            "integrity_check": "ok",
            "verified_baseline_rows": BASELINE_ROWS,
            "verified_canaries": cycle,
        })
        .to_string(),
    ))
}

fn eval_torn_worker_driver(
    db_path: &str,
    key_hex: &str,
    ordinal: u32,
    target_open_mask: i32,
    expect_unlink_on_open: bool,
    cycle: u32,
) -> js_sys::Promise {
    let script = r#"
        (async (dbPath, keyHex, ordinal, targetOpenMask, expectUnlinkOnOpen, cycle) => {
            const origin = globalThis.location.origin;
            const resources = performance.getEntriesByType('resource').map(r => r.name);
            let jsUrl = resources.find(u => u.includes('wasm-bindgen-test') && !u.endsWith('.wasm'));
            let wasmUrl = resources.find(u => u.endsWith('.wasm'));
            if (!jsUrl) {
                for (const s of Array.from(document.querySelectorAll('script'))) {
                    if (s.src && s.src.includes('wasm-bindgen-test')) {
                        jsUrl = s.src;
                        break;
                    }
                }
            }
            if (!jsUrl) jsUrl = `${origin}/wasm-bindgen-test`;
            if (!wasmUrl) wasmUrl = `${origin}/wasm-bindgen-test_bg.wasm`;

            const isClassicGlobal = typeof globalThis.wasm_bindgen === 'function';
            const workerBootstrap = isClassicGlobal
                ? `
                    importScripts(${JSON.stringify(jsUrl)});
                    await wasm_bindgen(${JSON.stringify(wasmUrl)});
                    const api = wasm_bindgen;
                    self.postMessage({ type: 'ready' });
                    self.onmessage = async ({ data }) => {
                        try {
                            const out = await api[data.fn](...data.args);
                            self.postMessage({ type: 'ok', value: out });
                        } catch (err) {
                            self.postMessage({ type: 'err', error: String(err && err.message ? err.message : err) });
                        }
                    };
                `
                : `
                    const mod = await import(${JSON.stringify(jsUrl)});
                    await mod.default(${JSON.stringify(wasmUrl)});
                    self.postMessage({ type: 'ready' });
                    self.onmessage = async ({ data }) => {
                        try {
                            const out = await mod[data.fn](...data.args);
                            self.postMessage({ type: 'ok', value: out });
                        } catch (err) {
                            self.postMessage({ type: 'err', error: String(err && err.message ? err.message : err) });
                        }
                    };
                `;

            const spawnWorker = async () => {
                const blob = new Blob([workerBootstrap], { type: 'text/javascript' });
                const blobUrl = URL.createObjectURL(blob);
                try {
                    const worker = isClassicGlobal
                        ? new Worker(blobUrl)
                        : new Worker(blobUrl, { type: 'module' });
                    await new Promise((resolve, reject) => {
                        worker.onmessage = (ev) => {
                            if (ev.data && ev.data.type === 'ready') resolve();
                            else if (ev.data && ev.data.type === 'err') reject(new Error(ev.data.error));
                        };
                        worker.onerror = (ev) => reject(new Error(ev.message || 'worker bootstrap error'));
                    });
                    return worker;
                } finally {
                    URL.revokeObjectURL(blobUrl);
                }
            };

            const callWorker = (worker, fn, args) => new Promise((resolve, reject) => {
                worker.onmessage = ({ data }) => {
                    if (data.type === 'ok') resolve(JSON.parse(data.value));
                    else reject(new Error(data.error));
                };
                worker.onerror = (ev) => reject(new Error(ev.message || 'worker runtime error'));
                worker.postMessage({ fn, args });
            });

            const worker1 = await spawnWorker();
            let stageSummary = null;
            try {
                stageSummary = await callWorker(
                    worker1,
                    'opfs_torn_worker_stage_and_tear',
                    [dbPath, keyHex, ordinal, targetOpenMask, cycle],
                );
            } finally {
                // Abruptly terminate Worker #1 right after the 257-byte torn sector flush.
                worker1.terminate();
            }

            let verifySummary = null;
            for (let attempt = 0; attempt < 40; attempt++) {
                const worker2 = await spawnWorker();
                try {
                    verifySummary = await callWorker(
                        worker2,
                        'opfs_torn_worker_reopen_and_verify',
                        [dbPath, keyHex, expectUnlinkOnOpen, cycle],
                    );
                    worker2.terminate();
                    break;
                } catch (err) {
                    worker2.terminate();
                    const msg = String(err && err.message ? err.message : err);
                    if (msg.includes('TransientInit:') && attempt + 1 < 40) {
                        await new Promise(r => setTimeout(r, 100));
                        continue;
                    }
                    throw err;
                }
            }
            return JSON.stringify({
                userAgent: navigator.userAgent,
                stage: stageSummary,
                worker_terminated: true,
                reopen: verifySummary,
            });
        })
    "#;

    let factory = js_sys::eval(script).expect("valid torn worker driver JS");
    let func: js_sys::Function = factory.dyn_into().expect("async driver function");
    let args = js_sys::Array::new();
    args.push(&JsValue::from_str(db_path));
    args.push(&JsValue::from_str(key_hex));
    args.push(&JsValue::from_f64(f64::from(ordinal)));
    args.push(&JsValue::from_f64(f64::from(target_open_mask)));
    args.push(&JsValue::from_bool(expect_unlink_on_open));
    args.push(&JsValue::from_f64(f64::from(cycle)));
    func.apply(&JsValue::UNDEFINED, &args)
        .expect("driver invocation")
        .dyn_into()
        .expect("Promise return")
}

#[wasm_bindgen_test]
async fn opfs_sector512_torn_write_before_flush_and_worker_terminate_recovers_cleanly() {
    let db_path = format!("v2-opfs-torn-{}.db", uuid::Uuid::new_v4());
    let key_hex = "d4".repeat(32);

    // Cycle 1: tear a MAIN_DB encrypted page mid-spill AFTER chunk-1 rollback journal sync
    //          (pagerPlayback must replay & unlink hot journal immediately on reopen).
    // Cycle 2: tear an early pre-sync MAIN_JOURNAL write (cold zero-header journal; DB untouched
    //          and journal unlinked cleanly on next write).
    // Cycle 3: tear a post-spill multi-chunk MAIN_JOURNAL write (ordinal=35, after chunk 1 has
    //          synced `aJournalMagic` and spilled pages to MAIN_DB; pagerPlayback must restore
    //          chunk-1 pages, tolerate the torn trailing 257B record, and unlink on reopen).
    let scenarios = [
        (3u32, SQLITE_OPEN_MAIN_DB, true, "MAIN_DB_MID_SPILL"),
        (
            4u32,
            SQLITE_OPEN_MAIN_JOURNAL,
            false,
            "MAIN_JOURNAL_PRE_SYNC",
        ),
        (
            35u32,
            SQLITE_OPEN_MAIN_JOURNAL,
            true,
            "MAIN_JOURNAL_POST_SPILL_CHUNK2",
        ),
    ];
    for (idx, (ordinal, mask, expect_unlink_on_open, label)) in scenarios.into_iter().enumerate() {
        let cycle = (idx + 1) as u32;
        let raw = wasm_bindgen_futures::JsFuture::from(eval_torn_worker_driver(
            &db_path,
            &key_hex,
            ordinal,
            mask,
            expect_unlink_on_open,
            cycle,
        ))
        .await
        .unwrap_or_else(|err| {
            panic!("OPFS torn-sector cycle {cycle} ({label}, ordinal={ordinal}) failed: {err:?}")
        });
        let summary_str = raw.as_string().expect("JSON summary string");
        web_sys::console::log_1(&JsValue::from_str(&format!(
            "OPFS-TORN cycle {cycle} ({label}, ordinal={ordinal}): {summary_str}"
        )));
        let summary: serde_json::Value =
            serde_json::from_str(&summary_str).expect("valid JSON summary");
        assert_eq!(summary["worker_terminated"], true);
        assert_eq!(summary["stage"]["torn_sector_fired"], true);
        assert_eq!(summary["stage"]["fired_partial_rc"], i64::from(SQLITE_OK));
        assert!(summary["stage"]["fired_amt"].as_i64().unwrap_or(0) >= 512);
        assert!(summary["stage"]["fired_offset"].as_i64().unwrap_or(-1) >= 0);
        assert_ne!(
            summary["stage"]["fired_flags"].as_i64().unwrap_or(0) & i64::from(mask),
            0,
            "torn write must hit requested file kind {label}"
        );
        assert_eq!(summary["stage"]["hot_journal_present_before_kill"], true);
        assert_eq!(summary["reopen"]["had_hot_journal_before_open"], true);
        if expect_unlink_on_open {
            assert_eq!(summary["reopen"]["journal_remains_after_open"], false);
        }
        assert_eq!(summary["reopen"]["journal_remains_after_write"], false);
        assert_eq!(summary["reopen"]["integrity_check"], "ok");
        assert_eq!(summary["reopen"]["verified_baseline_rows"], BASELINE_ROWS);
        assert_eq!(summary["reopen"]["verified_canaries"], cycle);
    }
}

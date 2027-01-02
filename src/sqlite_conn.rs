//! Shared SQLite connection wrapper for WASM (OPFS SAH VFS + sqlite3mc ChaCha20).
//!
//! Provides `SqliteConn` — a thin safe wrapper around the raw `sqlite3*` handle
//! from `sqlite-wasm-rs`. Used by:
//!   - `mls_storage.rs` — OpenMLS KV storage
//!   - `storage.rs` — conversation/message/sync storage
//!   - `credentials.rs` — credential storage
//!
//! All three share the same encrypted database file when the connection is
//! created once in `catbird_mls_init()` and passed via `Rc`.

use sqlite_wasm_rs::*;
use std::ffi::CString;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors from the WASM SQLite storage layer.
#[derive(Debug, thiserror::Error)]
pub enum WasmSqliteError {
    #[error("SQLite error ({code}): {message}")]
    Sqlite {
        code: i32,
        message: String,
        opfs_kind: Option<crate::wasm_error::OpfsErrorKind>,
    },

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Null pointer from SQLite")]
    NullPointer,

    #[error("{0}")]
    UnsupportedDataGeneration(#[from] crate::protocol::UnsupportedDataGenerationError),
}

impl WasmSqliteError {
    pub fn sqlite(code: i32, message: impl Into<String>) -> Self {
        let message = message.into();
        let opfs_kind = crate::wasm_error::infer_opfs_kind_from_sqlite(code, &message);
        Self::Sqlite {
            code,
            message,
            opfs_kind,
        }
    }

    pub fn opfs_quota_exceeded(code: i32, message: impl Into<String>) -> Self {
        Self::Sqlite {
            code,
            message: message.into(),
            opfs_kind: Some(crate::wasm_error::OpfsErrorKind::OpfsQuotaExceeded),
        }
    }

    pub fn opfs_write_failed(code: i32, message: impl Into<String>) -> Self {
        Self::Sqlite {
            code,
            message: message.into(),
            opfs_kind: Some(crate::wasm_error::OpfsErrorKind::OpfsWriteFailed),
        }
    }

    pub fn opfs_pool_init_or_quota(code: i32, message: impl Into<String>) -> Self {
        let message = message.into();
        if crate::wasm_error::is_quota_exceeded_diagnostic(&message) {
            Self::opfs_quota_exceeded(SQLITE_FULL, message)
        } else {
            Self::opfs_pool_init_failed(code, message)
        }
    }

    pub fn web_locks_unavailable(detail: impl Into<String>) -> Self {
        Self::Sqlite {
            code: SQLITE_CANTOPEN,
            message: format!(
                "Protected storage owner lock unavailable: {}",
                detail.into()
            ),
            opfs_kind: Some(crate::wasm_error::OpfsErrorKind::WebLocksUnavailable),
        }
    }

    pub fn duplicate_worker_ownership(message: impl Into<String>) -> Self {
        Self::Sqlite {
            code: SQLITE_BUSY,
            message: message.into(),
            opfs_kind: Some(crate::wasm_error::OpfsErrorKind::DuplicateWorkerOwnership),
        }
    }

    pub fn opfs_lock_contention(code: i32, message: impl Into<String>) -> Self {
        Self::Sqlite {
            code,
            message: message.into(),
            opfs_kind: Some(crate::wasm_error::OpfsErrorKind::OpfsLockContention),
        }
    }

    pub fn opfs_pool_init_failed(code: i32, message: impl Into<String>) -> Self {
        Self::Sqlite {
            code,
            message: message.into(),
            opfs_kind: Some(crate::wasm_error::OpfsErrorKind::OpfsPoolInitFailed),
        }
    }
}

impl From<serde_json::Error> for WasmSqliteError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serialization(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// SQLITE_TRANSIENT helper
// ---------------------------------------------------------------------------

/// Returns the SQLITE_TRANSIENT destructor constant, which tells SQLite to
/// make its own copy of the data immediately.
///
/// Delegates to `sqlite_wasm_rs::SQLITE_TRANSIENT()` instead of duplicating raw `transmute`.
pub fn sqlite_transient() -> sqlite3_destructor_type {
    SQLITE_TRANSIENT()
}

#[inline]
fn sqlite_len_i32(len: usize) -> Result<i32, WasmSqliteError> {
    i32::try_from(len).map_err(|_| {
        WasmSqliteError::sqlite(
            SQLITE_TOOBIG,
            format!("parameter length {len} exceeds i32::MAX"),
        )
    })
}

#[inline]
fn sqlite_col_idx(idx: usize) -> Result<i32, WasmSqliteError> {
    i32::try_from(idx).map_err(|_| {
        WasmSqliteError::sqlite(SQLITE_RANGE, format!("column index {idx} exceeds i32::MAX"))
    })
}

#[inline]
fn sqlite_nonneg_usize(raw: i32) -> usize {
    usize::try_from(raw).unwrap_or(0)
}

const STMT_CACHE_MAX_ENTRIES: usize = 128;
const DELETE_BATCH_MAX_VARS: usize = 500;
const LABYRINTH_QUEUE_ORDER_INDEXES_MARKER_KEY: &str = "browser.labyrinth_queue_order_indexes_v1";
const LABYRINTH_QUEUE_ORDER_INDEXES_DDL: &str = "\
CREATE INDEX IF NOT EXISTS idx_labyrinth_queue_convo_order \
    ON labyrinth_queue (conversation_id, seq ASC, created_at_ms ASC, item_id ASC); \
CREATE INDEX IF NOT EXISTS idx_labyrinth_queue_global_order \
    ON labyrinth_queue (seq ASC, created_at_ms ASC, item_id ASC);";

/// Compute the smallest byte slice strictly greater than all byte slices
/// starting with `prefix` under lexicographical (`memcmp`) ordering.
///
/// Carries leftward over trailing `0xFF` bytes, returning `None` when `prefix`
/// is empty or consists solely of `0xFF` bytes (callers fall back to `>= ?1`).
#[doc(hidden)]
pub fn prefix_upper_bound_bytes(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = prefix.to_vec();
    while let Some(last) = bytes.pop() {
        if last < 0xFF {
            bytes.push(last + 1);
            return Some(bytes);
        }
    }
    None
}

/// Compute the smallest valid UTF-8 string strictly greater than all UTF-8
/// strings starting with `prefix` under SQLite's `BINARY` (memcmp) collation.
///
/// Because UTF-8 preserves Unicode scalar ordering, incrementing the last
/// scalar value (skipping the UTF-16 surrogate gap and carrying over
/// `char::MAX`) yields an exact exclusive upper bound for all UTF-8 strings
/// sharing `prefix`. Returns `None` if `prefix` is empty or all `char::MAX`.
#[doc(hidden)]
pub fn prefix_upper_bound_str(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(last) = chars.pop() {
        let next_code = match u32::from(last) {
            0xD7FF => Some(0xE000),
            0x10_FFFF => None,
            code => Some(code + 1),
        };
        if let Some(next_ch) = next_code.and_then(char::from_u32) {
            chars.push(next_ch);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

/// Single RAII owner for every prepared `sqlite3_stmt*` (both cached and uncached).
///
/// Unconditionally resets and clears bindings on every exit path (normal, error, or panic)
/// so any `SQLITE_STATIC` borrowed slices are released before leaving scope. If `sql_key`
/// is `Some` and the bounded `stmt_cache` has capacity without an existing entry, the
/// statement is returned to `stmt_cache`; otherwise it is finalized via `sqlite3_finalize`.
struct PreparedStmt<'conn, 'bind> {
    conn: &'conn SqliteConn,
    sql_key: Option<String>,
    stmt: *mut sqlite3_stmt,
    _bound: std::marker::PhantomData<(&'bind str, &'bind [u8])>,
}

impl Drop for PreparedStmt<'_, '_> {
    fn drop(&mut self) {
        if self.stmt.is_null() {
            return;
        }
        // SAFETY: `self.stmt` is a live `sqlite3_stmt*` owned exclusively by this guard
        // for the lifetime of `&'conn SqliteConn`. Resetting and clearing bindings releases
        // any `SQLITE_STATIC` borrowed pointers before the caller's `'bind` slices end.
        unsafe {
            sqlite3_reset(self.stmt);
            sqlite3_clear_bindings(self.stmt);
        }
        let Some(key) = self.sql_key.take() else {
            // SAFETY: Uncached statement is exclusively owned by this guard and finalized once.
            unsafe {
                sqlite3_finalize(self.stmt);
            }
            return;
        };
        let mut cache = self.conn.stmt_cache.borrow_mut();
        if cache.len() < STMT_CACHE_MAX_ENTRIES && !cache.contains_key(&key) {
            cache.insert(key, self.stmt);
        } else {
            drop(cache);
            // SAFETY: Statement is not in `stmt_cache` and is exclusively owned by this guard.
            unsafe {
                sqlite3_finalize(self.stmt);
            }
        }
    }
}

/// Typed column reader for a `PreparedStmt` positioned on `SQLITE_ROW`.
struct SqliteRow<'a> {
    stmt: *mut sqlite3_stmt,
    _lifetime: std::marker::PhantomData<&'a ()>,
}

impl<'a> SqliteRow<'a> {
    #[inline]
    fn from_stmt(stmt: &'a PreparedStmt<'_, '_>) -> Self {
        Self {
            stmt: stmt.stmt,
            _lifetime: std::marker::PhantomData,
        }
    }

    #[inline]
    fn text_opt(&self, col: i32) -> Option<String> {
        // SAFETY: `self.stmt` is positioned on `SQLITE_ROW`. Calling `sqlite3_column_text`
        // before `sqlite3_column_bytes` follows SQLite's pointer-stability rule.
        let ptr = unsafe { sqlite3_column_text(self.stmt, col) };
        if ptr.is_null() {
            return None;
        }
        let len = sqlite_nonneg_usize(unsafe { sqlite3_column_bytes(self.stmt, col) });
        if len == 0 {
            return Some(String::new());
        }
        // SAFETY: `ptr` is non-null and valid for `len` bytes until the next step/reset.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        Some(String::from_utf8_lossy(bytes).into_owned())
    }

    #[inline]
    fn text(&self, col: i32) -> String {
        self.text_opt(col).unwrap_or_default()
    }

    #[inline]
    fn blob_opt(&self, col: i32) -> Option<Vec<u8>> {
        // SAFETY: `self.stmt` is positioned on `SQLITE_ROW`.
        if unsafe { sqlite3_column_type(self.stmt, col) } == SQLITE_NULL {
            return None;
        }
        let blob_ptr = unsafe { sqlite3_column_blob(self.stmt, col) };
        let blob_len = sqlite_nonneg_usize(unsafe { sqlite3_column_bytes(self.stmt, col) });
        if blob_ptr.is_null() || blob_len == 0 {
            Some(Vec::new())
        } else {
            // SAFETY: `blob_ptr` is non-null, `u8`-aligned, and valid for `blob_len > 0` bytes.
            let slice = unsafe { std::slice::from_raw_parts(blob_ptr.cast::<u8>(), blob_len) };
            Some(slice.to_vec())
        }
    }

    #[inline]
    fn blob(&self, col: i32) -> Vec<u8> {
        self.blob_opt(col).unwrap_or_default()
    }

    #[inline]
    fn i64(&self, col: i32) -> i64 {
        // SAFETY: `self.stmt` is positioned on `SQLITE_ROW`.
        unsafe { sqlite3_column_int64(self.stmt, col) }
    }

    #[inline]
    fn i64_strict_opt(&self, col: i32) -> Result<Option<i64>, WasmSqliteError> {
        // SAFETY: `self.stmt` is positioned on `SQLITE_ROW`.
        match unsafe { sqlite3_column_type(self.stmt, col) } {
            SQLITE_NULL => Ok(None),
            SQLITE_INTEGER => Ok(Some(unsafe { sqlite3_column_int64(self.stmt, col) })),
            SQLITE_TEXT => {
                let raw = self.text(col);
                raw.parse::<i64>()
                    .map(Some)
                    .map_err(|_| WasmSqliteError::Serialization(format!("invalid integer: {raw}")))
            }
            other => Err(WasmSqliteError::Serialization(format!(
                "unexpected SQLite column type {other} for integer column {col}"
            ))),
        }
    }

    #[inline]
    fn bool(&self, col: i32) -> bool {
        self.i64(col) != 0
    }
}

#[inline]
fn bind_text_static(
    conn: &SqliteConn,
    stmt: *mut sqlite3_stmt,
    idx: i32,
    val: &str,
) -> Result<(), WasmSqliteError> {
    if val.as_bytes().contains(&0) {
        return Err(WasmSqliteError::Serialization(
            "text parameter contains interior NUL byte".into(),
        ));
    }
    let val_len = sqlite_len_i32(val.len())?;
    // SAFETY: `stmt` is a live prepared statement; `val` is borrowed for `'bind` and bindings
    // are cleared by `PreparedStmt::drop` before `val` can go out of scope.
    // Rust `&str::as_ptr()` is always non-null even when `val_len == 0`, so empty strings
    // bind as `""` rather than SQL `NULL`.
    let ret =
        unsafe { sqlite3_bind_text(stmt, idx, val.as_ptr().cast(), val_len, SQLITE_STATIC()) };
    if ret != SQLITE_OK {
        return Err(conn.last_error(ret));
    }
    Ok(())
}

#[inline]
fn bind_int64(
    conn: &SqliteConn,
    stmt: *mut sqlite3_stmt,
    idx: i32,
    val: i64,
) -> Result<(), WasmSqliteError> {
    // SAFETY: `stmt` is a live prepared statement.
    let ret = unsafe { sqlite3_bind_int64(stmt, idx, val) };
    if ret != SQLITE_OK {
        return Err(conn.last_error(ret));
    }
    Ok(())
}

#[inline]
fn bind_blob_static(
    conn: &SqliteConn,
    stmt: *mut sqlite3_stmt,
    idx: i32,
    val: &[u8],
) -> Result<(), WasmSqliteError> {
    let val_len = sqlite_len_i32(val.len())?;
    // SAFETY: `stmt` is a live prepared statement; `val` is borrowed for the entire
    // execution of `stmt` and bindings are cleared before `val` can go out of scope.
    // Rust `&[u8]::as_ptr()` is always non-null even when `val_len == 0`, so empty slices
    // bind as `X''` rather than SQL `NULL`.
    let ret =
        unsafe { sqlite3_bind_blob(stmt, idx, val.as_ptr().cast(), val_len, SQLITE_STATIC()) };
    if ret != SQLITE_OK {
        return Err(conn.last_error(ret));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Safe SQLite wrapper (thin layer over sqlite-wasm-rs raw FFI)
// ---------------------------------------------------------------------------

/// Safe wrapper around a raw `sqlite3*` handle.
///
/// All methods that operate on the database are `&self` because SQLite compiled
/// with `SQLITE_THREADSAFE=0` is single-threaded (fine for WASM).
pub struct SqliteConn {
    db: *mut sqlite3,
    db_path: String,
    stmt_cache: std::cell::RefCell<std::collections::HashMap<String, *mut sqlite3_stmt>>,
    stmt_cache_hits: std::cell::Cell<u64>,
    stmt_cache_misses: std::cell::Cell<u64>,
}

thread_local! {
    static OPEN_DATABASES: std::cell::RefCell<std::collections::HashSet<String>> = std::cell::RefCell::new(std::collections::HashSet::new());
    static OPFS_OWNER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static OPFS_OWNER_RELEASE: std::cell::RefCell<Option<js_sys::Function>> = const { std::cell::RefCell::new(None) };
    static OPFS_OWNER_DONE: std::cell::RefCell<Option<js_sys::Promise>> = const { std::cell::RefCell::new(None) };
    static OPFS_PENDING_RELEASE: std::cell::RefCell<Option<js_sys::Promise>> = const { std::cell::RefCell::new(None) };
    static OPFS_POOL_PAUSE: std::cell::RefCell<Option<Box<dyn Fn()>>> = std::cell::RefCell::new(None);
    static OPFS_POOL_PAUSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static OPFS_INIT_FAULT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

const OPFS_OWNER_LOCK_NAME: &str = "catbird-mls-web:opfs-sahpool-owner";
const OPFS_INIT_FAULT_NONE: u8 = 0;
const OPFS_INIT_FAULT_INSTALL: u8 = 1;
const OPFS_INIT_FAULT_ENSURE_CAPACITY: u8 = 2;
const OPFS_INIT_FAULT_QUOTA_EXCEEDED: u8 = 3;

/// Use the signed archive time when available. Older queued records may lack a receipt.
pub(crate) fn archive_frame_position(
    frame: &catbird_mls::client::QueuedLabyrinthArchivePayload,
) -> Result<(i64, i64), catbird_mls::MLSError> {
    use catbird_mls::client::chat_wire::StoredArchivedReceipt;
    use catbird_mls::MLSError;

    let Some(raw) = frame.sequencer_receipt_json.as_deref() else {
        return Ok((frame.seq, frame.created_at_ms));
    };
    let receipt: StoredArchivedReceipt = serde_json::from_str(raw)?;
    if receipt.conversation_id != frame.conversation_id
        || receipt.seq != frame.seq as u64
        || receipt.sender_device_did_url
            != format!("{}#{}", frame.sender_did, frame.sender_device_id)
    {
        return Err(MLSError::Cryptography(
            "inconsistent stored archive receipt".into(),
        ));
    }
    Ok((frame.seq, receipt.issued_at_ms))
}

fn release_opfs_owner_lock() {
    OPFS_OWNER.with(|owner| owner.set(false));
    let release = OPFS_OWNER_RELEASE.with(|cell| cell.borrow_mut().take());
    let done = OPFS_OWNER_DONE.with(|cell| cell.borrow_mut().take());
    if let Some(resolve) = release {
        let _ = resolve.call0(&wasm_bindgen::JsValue::UNDEFINED);
    }
    if let Some(promise) = done {
        OPFS_PENDING_RELEASE.with(|cell| {
            *cell.borrow_mut() = Some(promise);
        });
    }
}

/// Await completion of any asynchronous Web Lock release triggered in this
/// Worker. Per the Web Locks API, resolving the callback's hold promise releases
/// the lock asynchronously when the outer `navigator.locks.request()` promise
/// settles; awaiting it avoids spurious `ifAvailable: true` contention on immediate retry.
async fn await_pending_opfs_release() {
    let pending = OPFS_PENDING_RELEASE.with(|cell| cell.borrow_mut().take());
    if let Some(promise) = pending {
        let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
    }
}

fn pause_opfs_pool_if_installed() {
    if OPFS_POOL_PAUSED.with(std::cell::Cell::get) {
        return;
    }
    let pause_fn = OPFS_POOL_PAUSE.with(|cell| cell.borrow_mut().take());
    if let Some(pause) = pause_fn {
        pause();
        OPFS_POOL_PAUSED.with(|paused| paused.set(true));
    }
}

/// Origin-wide exclusive owner of the persistent SAH pool. The pool itself does
/// not exclude other Workers or tabs: on a cold directory each context creates
/// its own backing files for the same database name (split brain).
///
/// Requests the Web Lock with `{ mode: "exclusive", ifAvailable: true }` so a
/// second Worker fails fast with `SQLITE_BUSY` instead of hanging forever, and
/// stores a release handle in thread-local state so setup errors or explicit
/// hand-off can release the lock cleanly before Worker termination.
async fn acquire_opfs_owner() -> Result<bool, WasmSqliteError> {
    use wasm_bindgen::{closure::Closure, JsCast, JsValue};
    if OPFS_OWNER.with(std::cell::Cell::get) {
        return Ok(false);
    }
    await_pending_opfs_release().await;
    if OPFS_OWNER.with(std::cell::Cell::get) {
        return Ok(false);
    }
    let unavailable = |detail: &str| WasmSqliteError::web_locks_unavailable(detail);
    let navigator = js_sys::Reflect::get(&js_sys::global(), &"navigator".into())
        .map_err(|_| unavailable("no navigator"))?;
    let locks = js_sys::Reflect::get(&navigator, &"locks".into())
        .ok()
        .filter(|value| value.is_object())
        .ok_or_else(|| unavailable("Web Locks API missing"))?;
    let request: js_sys::Function = js_sys::Reflect::get(&locks, &"request".into())
        .ok()
        .and_then(|value| value.dyn_into().ok())
        .ok_or_else(|| unavailable("Web Locks API missing"))?;
    let options = js_sys::Object::new();
    js_sys::Reflect::set(&options, &"mode".into(), &"exclusive".into())
        .map_err(|_| unavailable("lock options"))?;
    js_sys::Reflect::set(&options, &"ifAvailable".into(), &JsValue::TRUE)
        .map_err(|_| unavailable("lock options"))?;

    let mut granted_resolve = None;
    let mut granted_reject = None;
    let granted = js_sys::Promise::new(&mut |resolve, reject| {
        granted_resolve = Some(resolve);
        granted_reject = Some(reject);
    });
    let granted_resolve = granted_resolve.ok_or_else(|| unavailable("promise"))?;
    let granted_reject = granted_reject.ok_or_else(|| unavailable("promise"))?;

    let callback = Closure::once_into_js(move |lock: JsValue| -> JsValue {
        if lock.is_null() || lock.is_undefined() {
            let _ = granted_resolve.call1(&JsValue::UNDEFINED, &JsValue::FALSE);
            JsValue::UNDEFINED
        } else {
            let mut release_fn = None;
            let hold_promise = js_sys::Promise::new(&mut |resolve, _| {
                release_fn = Some(resolve);
            });
            OPFS_OWNER_RELEASE.with(|cell| {
                let prev = std::mem::replace(&mut *cell.borrow_mut(), release_fn);
                if let Some(prev_resolve) = prev {
                    let _ = prev_resolve.call0(&JsValue::UNDEFINED);
                }
            });
            let _ = granted_resolve.call1(&JsValue::UNDEFINED, &JsValue::TRUE);
            hold_promise.into()
        }
    });
    let req_result = request
        .call3(&locks, &OPFS_OWNER_LOCK_NAME.into(), &options, &callback)
        .map_err(|_| unavailable("request rejected"))?;
    let req_promise: Option<js_sys::Promise> = req_result.clone().dyn_into().ok();
    if let Ok(catch_fn) = js_sys::Reflect::get(&req_result, &"catch".into())
        .and_then(|value| value.dyn_into::<js_sys::Function>())
    {
        let _ = catch_fn.call1(&req_result, &granted_reject);
    }
    let owned = wasm_bindgen_futures::JsFuture::from(granted)
        .await
        .map_err(|_| unavailable("request failed"))?;
    if owned.as_bool() != Some(true) {
        return Err(WasmSqliteError::duplicate_worker_ownership(
            "Protected OPFS storage lock is held by another Worker",
        ));
    }
    let still_held = OPFS_OWNER_RELEASE.with(|cell| cell.borrow().is_some());
    if !still_held {
        if let Some(promise) = req_promise {
            let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
        }
        return Err(WasmSqliteError::opfs_lock_contention(
            SQLITE_BUSY,
            "Protected OPFS storage lock was released during acquisition",
        ));
    }
    OPFS_OWNER_DONE.with(|cell| {
        *cell.borrow_mut() = req_promise;
    });
    OPFS_OWNER.with(|owner| owner.set(true));
    Ok(true)
}
const OPFS_RAW_VFS_NAME: &std::ffi::CStr = c"opfs-sahpool";
const OPFS_SECTOR512_VFS_NAME: &std::ffi::CStr = c"opfs-sahpool-mc";
const ENCRYPTED_OPFS_VFS_NAME: &std::ffi::CStr = c"multipleciphers-opfs-sahpool-mc";

/// Thin SQLite VFS adapter between `sqlite3mc` and `opfs-sahpool` that reports
/// SQLite's standard 512-byte sector size (`SQLITE_DEFAULT_SECTOR_SIZE`) while
/// forwarding all file and namespace operations unchanged to `opfs-sahpool`.
///
/// Why this is required:
/// `sqlite-wasm-vfs`'s `opfs-sahpool` advertises `xSectorSize = 4096`, matching
/// our 4096-byte ChaCha20 database `page_size`. In `sqlite3mc` 2.x,
/// `mcWriteMainJournal` leaves `mcFile->pageNo` set to the trailing 4-byte
/// journal record checksum after each page record and encrypts any subsequent
/// write whose byte length equals `pageSize` (`4096`). Whenever SQLite writes a
/// second journal header (`cache_spill`, large multi-chunk transactions, or
/// retained journals) with `JOURNAL_HDR_SZ == 4096 == pageSize`,
/// `mcWriteMainJournal` mistakenly encrypts the plaintext journal header,
/// corrupting `cksumInit` and aborting hot-journal crash recovery early.
/// Reporting `xSectorSize = 512` sets `JOURNAL_HDR_SZ = 512 != 4096` without
/// altering `opfs-sahpool`'s physical 4096-byte slot header offset or on-disk
/// database format.
mod opfs_sector512_vfs {
    use super::{OPFS_RAW_VFS_NAME, OPFS_SECTOR512_VFS_NAME};
    use sqlite_wasm_rs::*;
    use std::ffi::{c_char, c_int, c_void};

    const SQLITE_SECTOR_SIZE_512: c_int = 512;

    #[derive(Clone, Copy, Default)]
    struct TornSectorFault {
        armed_remaining: u32,
        partial_bytes: usize,
        target_open_mask: c_int,
        fired: bool,
        fenced: bool,
        fired_partial_rc: c_int,
        fired_flags: c_int,
        fired_offset: sqlite3_int64,
        fired_amt: c_int,
    }

    thread_local! {
        // 1-byte fast-path guard so unarmed production I/O avoids copying `TornSectorFault`
        // or reading `Sector512File::open_flags`.
        static TORN_FAULT_ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static QUOTA_FAULT_REMAINING: std::cell::Cell<Option<u32>> =
            const { std::cell::Cell::new(None) };
        static TORN_SECTOR_FAULT: std::cell::Cell<TornSectorFault> =
            const { std::cell::Cell::new(TornSectorFault {
                armed_remaining: 0,
                partial_bytes: 0,
                target_open_mask: 0,
                fired: false,
                fenced: false,
                fired_partial_rc: 0,
                fired_flags: 0,
                fired_offset: 0,
                fired_amt: 0,
            }) };
    }

    pub fn arm_torn_sector_write(ordinal: u32, partial_bytes: usize, target_open_mask: c_int) {
        assert!(ordinal >= 1, "ordinal must be >= 1");
        assert!(
            (1..512).contains(&partial_bytes),
            "partial_bytes must be within 1..512"
        );
        TORN_SECTOR_FAULT.with(|cell| {
            cell.set(TornSectorFault {
                armed_remaining: ordinal,
                partial_bytes,
                target_open_mask,
                fired: false,
                fenced: false,
                fired_partial_rc: 0,
                fired_flags: 0,
                fired_offset: 0,
                fired_amt: 0,
            });
        });
        TORN_FAULT_ACTIVE.with(|cell| cell.set(true));
    }

    pub fn torn_sector_info() -> (bool, i32, i32, i64, i32) {
        TORN_SECTOR_FAULT.with(|cell| {
            let f = cell.get();
            (
                f.fired,
                f.fired_partial_rc,
                f.fired_flags,
                f.fired_offset,
                f.fired_amt,
            )
        })
    }

    pub fn clear_torn_sector_fault() {
        TORN_FAULT_ACTIVE.with(|cell| cell.set(false));
        TORN_SECTOR_FAULT.with(|cell| cell.set(TornSectorFault::default()));
    }

    pub fn arm_quota_exceeded_fault(remaining_writes: u32) {
        QUOTA_FAULT_REMAINING.with(|cell| cell.set(Some(remaining_writes)));
    }

    pub fn clear_quota_exceeded_fault() {
        QUOTA_FAULT_REMAINING.with(|cell| cell.set(None));
    }

    #[repr(C)]
    struct Sector512File {
        base: sqlite3_file,
        open_flags: c_int,
    }

    // `sqlite3mc_file` on wasm32 is 44 bytes (4-byte aligned), so `Sector512File` MUST NOT
    // require stricter alignment than `sqlite3_file`, while its size stays 8-byte aligned so
    // `inner_file` preserves 8-byte alignment for inner SQLite file structs.
    const _: () =
        assert!(std::mem::align_of::<Sector512File>() == std::mem::align_of::<sqlite3_file>());
    const _: () = assert!(std::mem::size_of::<Sector512File>().is_multiple_of(8));

    /// Returns a pointer to the wrapped `opfs-sahpool` `sqlite3_file` allocated immediately
    /// after `Sector512File` inside SQLite's `szOsFile` allocation.
    ///
    /// # Safety
    /// `p_file` must point to a buffer of at least `size_of::<Sector512File>() + (*real).szOsFile`
    /// bytes allocated by SQLite for `opfs-sahpool-mc` and aligned to `align_of::<Sector512File>()`.
    #[inline]
    unsafe fn inner_file(p_file: *mut sqlite3_file) -> *mut sqlite3_file {
        p_file.cast::<Sector512File>().add(1).cast::<sqlite3_file>()
    }

    /// Looks up the registered `opfs-sahpool` VFS descriptor.
    ///
    /// # Safety
    /// SQLite WASM runtime must be initialized in this single-threaded Worker.
    #[inline]
    unsafe fn raw_opfs_vfs() -> *mut sqlite3_vfs {
        sqlite3_vfs_find(OPFS_RAW_VFS_NAME.as_ptr())
    }

    static SECTOR512_IO_METHODS: sqlite3_io_methods = sqlite3_io_methods {
        iVersion: 1,
        xClose: Some(io_close),
        xRead: Some(io_read),
        xWrite: Some(io_write),
        xTruncate: Some(io_truncate),
        xSync: Some(io_sync),
        xFileSize: Some(io_file_size),
        xLock: Some(io_lock),
        xUnlock: Some(io_unlock),
        xCheckReservedLock: Some(io_check_reserved_lock),
        xFileControl: Some(io_file_control),
        xSectorSize: Some(io_sector_size),
        xDeviceCharacteristics: Some(io_device_characteristics),
        xShmMap: None,
        xShmLock: None,
        xShmBarrier: None,
        xShmUnmap: None,
        xFetch: None,
        xUnfetch: None,
    };

    unsafe extern "C" fn io_close(p_file: *mut sqlite3_file) -> c_int {
        let inner = inner_file(p_file);
        let rc = match (*inner).pMethods.as_ref().and_then(|m| m.xClose) {
            Some(close) => close(inner),
            None => SQLITE_OK,
        };
        (*p_file).pMethods = std::ptr::null();
        rc
    }

    unsafe extern "C" fn io_read(
        p_file: *mut sqlite3_file,
        buf: *mut c_void,
        amt: c_int,
        offset: sqlite3_int64,
    ) -> c_int {
        let inner = inner_file(p_file);
        match (*inner).pMethods.as_ref().and_then(|m| m.xRead) {
            Some(read) => read(inner, buf, amt, offset),
            None => SQLITE_IOERR_READ,
        }
    }

    unsafe extern "C" fn io_write(
        p_file: *mut sqlite3_file,
        buf: *const c_void,
        amt: c_int,
        offset: sqlite3_int64,
    ) -> c_int {
        let inner = inner_file(p_file);
        let Some(write_fn) = (*inner).pMethods.as_ref().and_then(|m| m.xWrite) else {
            return SQLITE_IOERR_WRITE;
        };
        if let Some(remaining) = QUOTA_FAULT_REMAINING.with(std::cell::Cell::get) {
            if remaining == 0 {
                return SQLITE_FULL;
            }
            QUOTA_FAULT_REMAINING.with(|cell| cell.set(Some(remaining - 1)));
        }
        if TORN_FAULT_ACTIVE.with(std::cell::Cell::get) {
            let open_flags = (*p_file.cast::<Sector512File>()).open_flags;
            let mut fault = TORN_SECTOR_FAULT.with(std::cell::Cell::get);
            if fault.fenced {
                return SQLITE_IOERR_WRITE;
            }
            let target_matches =
                fault.target_open_mask == 0 || (open_flags & fault.target_open_mask) != 0;
            if fault.armed_remaining > 0 && target_matches && amt >= SQLITE_SECTOR_SIZE_512 {
                if fault.armed_remaining == 1 {
                    let partial = (fault.partial_bytes as c_int).min(amt - 1).max(1);
                    let partial_rc = write_fn(inner, buf, partial, offset);
                    fault.armed_remaining = 0;
                    fault.fired = partial_rc == SQLITE_OK;
                    fault.fenced = true;
                    fault.fired_partial_rc = partial_rc;
                    fault.fired_flags = open_flags;
                    fault.fired_offset = offset;
                    fault.fired_amt = amt;
                    TORN_SECTOR_FAULT.with(|cell| cell.set(fault));
                    return SQLITE_IOERR_WRITE;
                } else {
                    fault.armed_remaining -= 1;
                    TORN_SECTOR_FAULT.with(|cell| cell.set(fault));
                }
            }
        }
        write_fn(inner, buf, amt, offset)
    }

    unsafe extern "C" fn io_truncate(p_file: *mut sqlite3_file, size: sqlite3_int64) -> c_int {
        if QUOTA_FAULT_REMAINING.with(std::cell::Cell::get) == Some(0) {
            return SQLITE_FULL;
        }
        if TORN_FAULT_ACTIVE.with(std::cell::Cell::get)
            && TORN_SECTOR_FAULT.with(std::cell::Cell::get).fenced
        {
            return SQLITE_IOERR_TRUNCATE;
        }
        let inner = inner_file(p_file);
        match (*inner).pMethods.as_ref().and_then(|m| m.xTruncate) {
            Some(truncate) => truncate(inner, size),
            None => SQLITE_IOERR_TRUNCATE,
        }
    }

    unsafe extern "C" fn io_sync(p_file: *mut sqlite3_file, flags: c_int) -> c_int {
        if TORN_FAULT_ACTIVE.with(std::cell::Cell::get)
            && TORN_SECTOR_FAULT.with(std::cell::Cell::get).fenced
        {
            return SQLITE_IOERR_FSYNC;
        }
        let inner = inner_file(p_file);
        match (*inner).pMethods.as_ref().and_then(|m| m.xSync) {
            Some(sync) => sync(inner, flags),
            None => SQLITE_IOERR_FSYNC,
        }
    }

    unsafe extern "C" fn io_file_size(
        p_file: *mut sqlite3_file,
        p_size: *mut sqlite3_int64,
    ) -> c_int {
        let inner = inner_file(p_file);
        match (*inner).pMethods.as_ref().and_then(|m| m.xFileSize) {
            Some(file_size) => file_size(inner, p_size),
            None => SQLITE_IOERR_FSTAT,
        }
    }

    unsafe extern "C" fn io_lock(p_file: *mut sqlite3_file, lock: c_int) -> c_int {
        let inner = inner_file(p_file);
        match (*inner).pMethods.as_ref().and_then(|m| m.xLock) {
            Some(lock_fn) => lock_fn(inner, lock),
            None => SQLITE_IOERR_LOCK,
        }
    }

    unsafe extern "C" fn io_unlock(p_file: *mut sqlite3_file, lock: c_int) -> c_int {
        let inner = inner_file(p_file);
        match (*inner).pMethods.as_ref().and_then(|m| m.xUnlock) {
            Some(unlock_fn) => unlock_fn(inner, lock),
            None => SQLITE_IOERR_UNLOCK,
        }
    }

    unsafe extern "C" fn io_check_reserved_lock(
        p_file: *mut sqlite3_file,
        p_res_out: *mut c_int,
    ) -> c_int {
        let inner = inner_file(p_file);
        match (*inner)
            .pMethods
            .as_ref()
            .and_then(|m| m.xCheckReservedLock)
        {
            Some(check) => check(inner, p_res_out),
            None => SQLITE_IOERR_CHECKRESERVEDLOCK,
        }
    }

    unsafe extern "C" fn io_file_control(
        p_file: *mut sqlite3_file,
        op: c_int,
        p_arg: *mut c_void,
    ) -> c_int {
        if TORN_FAULT_ACTIVE.with(std::cell::Cell::get)
            && matches!(op, SQLITE_FCNTL_SIZE_HINT | SQLITE_FCNTL_SYNC)
            && TORN_SECTOR_FAULT.with(std::cell::Cell::get).fenced
        {
            return SQLITE_IOERR_WRITE;
        }
        let inner = inner_file(p_file);
        match (*inner).pMethods.as_ref().and_then(|m| m.xFileControl) {
            Some(fcntl) => fcntl(inner, op, p_arg),
            None => SQLITE_NOTFOUND,
        }
    }

    unsafe extern "C" fn io_sector_size(_p_file: *mut sqlite3_file) -> c_int {
        SQLITE_SECTOR_SIZE_512
    }

    unsafe extern "C" fn io_device_characteristics(p_file: *mut sqlite3_file) -> c_int {
        let inner = inner_file(p_file);
        match (*inner)
            .pMethods
            .as_ref()
            .and_then(|m| m.xDeviceCharacteristics)
        {
            Some(dc) => dc(inner),
            None => 0,
        }
    }

    unsafe extern "C" fn vfs_open(
        _p_vfs: *mut sqlite3_vfs,
        z_name: sqlite3_filename,
        p_file: *mut sqlite3_file,
        flags: c_int,
        p_out_flags: *mut c_int,
    ) -> c_int {
        (*p_file).pMethods = std::ptr::null();
        let real = raw_opfs_vfs();
        if real.is_null() {
            return SQLITE_CANTOPEN;
        }
        let Some(open_fn) = (*real).xOpen else {
            return SQLITE_CANTOPEN;
        };
        let inner = inner_file(p_file);
        let rc = open_fn(real, z_name, inner, flags, p_out_flags);
        if rc == SQLITE_OK && !(*inner).pMethods.is_null() {
            let wrapper = p_file.cast::<Sector512File>();
            (*wrapper).base.pMethods = &SECTOR512_IO_METHODS;
            (*wrapper).open_flags = flags;
        }
        rc
    }

    unsafe extern "C" fn vfs_delete(
        _p_vfs: *mut sqlite3_vfs,
        z_name: *const c_char,
        sync_dir: c_int,
    ) -> c_int {
        if TORN_FAULT_ACTIVE.with(std::cell::Cell::get)
            && TORN_SECTOR_FAULT.with(std::cell::Cell::get).fenced
        {
            return SQLITE_IOERR_DELETE;
        }
        let real = raw_opfs_vfs();
        if real.is_null() {
            return SQLITE_IOERR_DELETE;
        }
        match (*real).xDelete {
            Some(del) => del(real, z_name, sync_dir),
            None => SQLITE_IOERR_DELETE,
        }
    }

    unsafe extern "C" fn vfs_access(
        _p_vfs: *mut sqlite3_vfs,
        z_name: *const c_char,
        flags: c_int,
        p_res_out: *mut c_int,
    ) -> c_int {
        let real = raw_opfs_vfs();
        if real.is_null() {
            return SQLITE_IOERR_ACCESS;
        }
        match (*real).xAccess {
            Some(access) => access(real, z_name, flags, p_res_out),
            None => SQLITE_IOERR_ACCESS,
        }
    }

    unsafe extern "C" fn vfs_full_pathname(
        _p_vfs: *mut sqlite3_vfs,
        z_name: *const c_char,
        n_out: c_int,
        z_out: *mut c_char,
    ) -> c_int {
        let real = raw_opfs_vfs();
        if real.is_null() {
            return SQLITE_CANTOPEN;
        }
        match (*real).xFullPathname {
            Some(full_path) => full_path(real, z_name, n_out, z_out),
            None => SQLITE_CANTOPEN,
        }
    }

    unsafe extern "C" fn vfs_randomness(
        _p_vfs: *mut sqlite3_vfs,
        n_byte: c_int,
        z_out: *mut c_char,
    ) -> c_int {
        let real = raw_opfs_vfs();
        if real.is_null() {
            return 0;
        }
        match (*real).xRandomness {
            Some(randomness) => randomness(real, n_byte, z_out),
            None => 0,
        }
    }

    unsafe extern "C" fn vfs_sleep(_p_vfs: *mut sqlite3_vfs, microseconds: c_int) -> c_int {
        let real = raw_opfs_vfs();
        if real.is_null() {
            return 0;
        }
        match (*real).xSleep {
            Some(sleep) => sleep(real, microseconds),
            None => 0,
        }
    }

    unsafe extern "C" fn vfs_current_time(_p_vfs: *mut sqlite3_vfs, p_out: *mut f64) -> c_int {
        let real = raw_opfs_vfs();
        if real.is_null() {
            return SQLITE_ERROR;
        }
        match (*real).xCurrentTime {
            Some(current_time) => current_time(real, p_out),
            None => SQLITE_ERROR,
        }
    }

    unsafe extern "C" fn vfs_get_last_error(
        _p_vfs: *mut sqlite3_vfs,
        n_buf: c_int,
        z_buf: *mut c_char,
    ) -> c_int {
        let real = raw_opfs_vfs();
        if real.is_null() {
            return 0;
        }
        match (*real).xGetLastError {
            Some(last_err) => last_err(real, n_buf, z_buf),
            None => 0,
        }
    }

    unsafe extern "C" fn vfs_current_time_int64(
        _p_vfs: *mut sqlite3_vfs,
        p_out: *mut sqlite3_int64,
    ) -> c_int {
        let real = raw_opfs_vfs();
        if real.is_null() {
            return SQLITE_ERROR;
        }
        match (*real).xCurrentTimeInt64 {
            Some(current_time) => current_time(real, p_out),
            None => SQLITE_ERROR,
        }
    }

    /// Registers the 512-byte sector VFS shim (`opfs-sahpool-mc`) over `opfs-sahpool` if not
    /// already registered.
    ///
    /// # Safety
    /// Must be called after `opfs-sahpool` has been installed in this single-threaded WASM Worker.
    pub unsafe fn ensure_registered() -> c_int {
        if !sqlite3_vfs_find(OPFS_SECTOR512_VFS_NAME.as_ptr()).is_null() {
            return SQLITE_OK;
        }
        let real = raw_opfs_vfs();
        if real.is_null() || (*real).szOsFile <= 0 {
            return SQLITE_CANTOPEN;
        }
        let Some(sz_os_file) = c_int::try_from(std::mem::size_of::<Sector512File>())
            .ok()
            .and_then(|hdr| hdr.checked_add((*real).szOsFile))
        else {
            return SQLITE_CANTOPEN;
        };
        let vfs = Box::leak(Box::new(sqlite3_vfs {
            iVersion: 2,
            szOsFile: sz_os_file,
            mxPathname: (*real).mxPathname,
            pNext: std::ptr::null_mut(),
            zName: OPFS_SECTOR512_VFS_NAME.as_ptr(),
            pAppData: std::ptr::null_mut(),
            xOpen: Some(vfs_open),
            xDelete: Some(vfs_delete),
            xAccess: Some(vfs_access),
            xFullPathname: Some(vfs_full_pathname),
            xDlOpen: None,
            xDlError: None,
            xDlSym: None,
            xDlClose: None,
            xRandomness: Some(vfs_randomness),
            xSleep: Some(vfs_sleep),
            xCurrentTime: Some(vfs_current_time),
            xGetLastError: Some(vfs_get_last_error),
            xCurrentTimeInt64: Some(vfs_current_time_int64),
            xSetSystemCall: None,
            xGetSystemCall: None,
            xNextSystemCall: None,
        }));
        sqlite3_vfs_register(vfs, 0)
    }
}

/// Test-only fault-injection hook for `tests/opfs_torn_sector_recovery.rs` (`Verification v2 §5.1`):
/// arms `opfs_sector512_vfs` to flush only `partial_bytes` (`1..512`) of the `ordinal`-th `>=512B`
/// `xWrite` before returning `SQLITE_IOERR_WRITE` and fencing all subsequent writes/syncs/deletes
/// on the same worker until `worker.terminate()`.
#[doc(hidden)]
pub fn arm_opfs_torn_sector_write_for_test(
    ordinal: u32,
    partial_bytes: usize,
    target_open_mask: i32,
) {
    opfs_sector512_vfs::arm_torn_sector_write(ordinal, partial_bytes, target_open_mask);
}

#[doc(hidden)]
pub fn opfs_torn_sector_info_for_test() -> (bool, i32, i32, i64, i32) {
    opfs_sector512_vfs::torn_sector_info()
}

#[doc(hidden)]
pub fn clear_opfs_torn_sector_fault_for_test() {
    opfs_sector512_vfs::clear_torn_sector_fault();
}

/// Test-only fault-injection hook simulating OPFS `QuotaExceededError` (`SQLITE_FULL`) after
/// `remaining_writes` successful VFS writes on the encrypted OPFS VFS.
#[doc(hidden)]
pub fn arm_opfs_quota_exceeded_for_test(remaining_writes: u32) {
    opfs_sector512_vfs::arm_quota_exceeded_fault(remaining_writes);
}

#[doc(hidden)]
pub fn clear_opfs_quota_exceeded_for_test() {
    opfs_sector512_vfs::clear_quota_exceeded_fault();
}

/// Test-only fault-injection hook for `SqliteConn::initialize_opfs`.
/// Accepts `"install"`, `"ensure_capacity"`, or `"quota_exceeded"` to inject a one-shot failure and
/// verify that the OPFS Web Lock and `OPFS_OWNER` flag are released on error.
#[doc(hidden)]
pub fn arm_opfs_init_failure_for_test(stage: &str) {
    let code = match stage {
        "install" => OPFS_INIT_FAULT_INSTALL,
        "ensure_capacity" => OPFS_INIT_FAULT_ENSURE_CAPACITY,
        "quota_exceeded" => OPFS_INIT_FAULT_QUOTA_EXCEEDED,
        _ => panic!("unsupported OPFS init failure stage: {stage}"),
    };
    OPFS_INIT_FAULT.with(|fault| fault.set(code));
}

#[doc(hidden)]
pub fn clear_opfs_init_failure_for_test() {
    OPFS_INIT_FAULT.with(|fault| fault.set(OPFS_INIT_FAULT_NONE));
}

#[doc(hidden)]
pub fn opfs_owner_held_for_test() -> bool {
    OPFS_OWNER.with(std::cell::Cell::get)
}

impl SqliteConn {
    /// Register persistent OPFS storage in a dedicated Worker. A locked or
    /// unavailable pool is an error; never fall back to the default RAM VFS.
    /// Exactly one Worker per origin may own the pool at a time.
    ///
    /// If any setup step fails after acquiring the origin-wide Web Lock, the
    /// lock is released and `OPFS_OWNER` is reset to `false` so retries or
    /// other Workers do not deadlock.
    pub async fn initialize_opfs() -> Result<(), WasmSqliteError> {
        let acquired_now = acquire_opfs_owner().await?;
        let pool_paused = OPFS_POOL_PAUSED.with(std::cell::Cell::get);
        // SAFETY: `ENCRYPTED_OPFS_VFS_NAME` is a static NUL-terminated CStr; `sqlite3_vfs_find`
        // reads the name without retaining it.
        if !pool_paused
            && OPFS_INIT_FAULT.with(std::cell::Cell::get) == OPFS_INIT_FAULT_NONE
            && unsafe { !sqlite3_vfs_find(ENCRYPTED_OPFS_VFS_NAME.as_ptr()).is_null() }
        {
            return Ok(());
        }

        let setup_res: Result<(), WasmSqliteError> = async {
            if OPFS_INIT_FAULT.with(std::cell::Cell::get) == OPFS_INIT_FAULT_INSTALL {
                OPFS_INIT_FAULT.with(|fault| fault.set(OPFS_INIT_FAULT_NONE));
                return Err(WasmSqliteError::opfs_pool_init_failed(
                    SQLITE_CANTOPEN,
                    "OPFS initialization failed: injected sahpool::install failure",
                ));
            }
            if OPFS_INIT_FAULT.with(std::cell::Cell::get) == OPFS_INIT_FAULT_QUOTA_EXCEEDED {
                OPFS_INIT_FAULT.with(|fault| fault.set(OPFS_INIT_FAULT_NONE));
                return Err(WasmSqliteError::opfs_quota_exceeded(
                    SQLITE_FULL,
                    "OPFS initialization failed: QuotaExceededError: browser storage quota exhausted",
                ));
            }
            let pool = sqlite_wasm_vfs::sahpool::install::<WasmOsCallback>(
                &sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfg::default(),
                false,
            )
            .await
            .map_err(|error| {
                WasmSqliteError::opfs_pool_init_or_quota(
                    SQLITE_CANTOPEN,
                    format!("OPFS initialization failed: {error}"),
                )
            })?;
            if OPFS_POOL_PAUSED.with(std::cell::Cell::get) {
                pool.resume().await.map_err(|error| {
                    WasmSqliteError::opfs_pool_init_or_quota(
                        SQLITE_CANTOPEN,
                        format!("OPFS pool resume failed: {error}"),
                    )
                })?;
                OPFS_POOL_PAUSED.with(|paused| paused.set(false));
            }
            if OPFS_INIT_FAULT.with(std::cell::Cell::get) == OPFS_INIT_FAULT_ENSURE_CAPACITY {
                OPFS_INIT_FAULT.with(|fault| fault.set(OPFS_INIT_FAULT_NONE));
                let _ = pool.pause();
                OPFS_POOL_PAUSED.with(|paused| paused.set(true));
                return Err(WasmSqliteError::opfs_pool_init_failed(
                    SQLITE_CANTOPEN,
                    "Protected OPFS capacity unavailable: injected ensure_capacity failure",
                ));
            }
            // DELETE releases the journal entry after each transaction, so the
            // original 128 slots still hold 128 persistent account databases.
            // ensure_capacity grows existing smaller pools in place.
            if let Err(error) = pool.ensure_capacity(128).await {
                let _ = pool.pause();
                OPFS_POOL_PAUSED.with(|paused| paused.set(true));
                return Err(WasmSqliteError::opfs_pool_init_or_quota(
                    SQLITE_CANTOPEN,
                    format!("Protected OPFS capacity unavailable: {error}"),
                ));
            }
            OPFS_POOL_PAUSE.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    let _ = pool.pause();
                }));
            });
            // SAFETY: `sahpool::install` completed above in this dedicated single-threaded Worker.
            let shim_rc = unsafe { opfs_sector512_vfs::ensure_registered() };
            if shim_rc != SQLITE_OK {
                return Err(WasmSqliteError::opfs_pool_init_failed(
                    shim_rc,
                    "cannot register 512-sector OPFS VFS adapter",
                ));
            }
            // sqlite3mc encryption requires its wrapper around the persistent VFS,
            // not an open directly against the underlying OPFS implementation.
            // SAFETY: Both VFS names are static NUL-terminated CStrs, and `OPFS_SECTOR512_VFS_NAME`
            // was registered with `SQLITE_OK` above.
            if unsafe { sqlite3_vfs_find(ENCRYPTED_OPFS_VFS_NAME.as_ptr()) }.is_null() {
                let result = unsafe { sqlite3mc_vfs_create(OPFS_SECTOR512_VFS_NAME.as_ptr(), 0) };
                if result != SQLITE_OK {
                    return Err(WasmSqliteError::opfs_pool_init_failed(
                        result,
                        "cannot register encrypted OPFS VFS",
                    ));
                }
            }
            Ok(())
        }
        .await;

        if let Err(err) = setup_res {
            if acquired_now || OPEN_DATABASES.with(|paths| paths.borrow().is_empty()) {
                pause_opfs_pool_if_installed();
                release_opfs_owner_lock();
                await_pending_opfs_release().await;
            }
            return Err(err);
        }
        Ok(())
    }

    /// Cleanly pause the OPFS SAH pool and release the origin-wide Web Lock
    /// after all databases in this Worker have been closed.
    ///
    /// Fails with `SQLITE_BUSY` if any `SqliteConn` is still open so two
    /// Workers can never hold the same OPFS pool concurrently.
    pub fn release_opfs_owner() -> Result<(), WasmSqliteError> {
        if OPEN_DATABASES.with(|paths| !paths.borrow().is_empty()) {
            return Err(WasmSqliteError::opfs_lock_contention(
                SQLITE_BUSY,
                "Cannot release OPFS owner lock while databases are still open",
            ));
        }
        pause_opfs_pool_if_installed();
        release_opfs_owner_lock();
        Ok(())
    }

    /// Async variant of [`Self::release_opfs_owner`] that also awaits settlement
    /// of the browser Web Locks API request promise before returning.
    pub async fn release_opfs_owner_async() -> Result<(), WasmSqliteError> {
        Self::release_opfs_owner()?;
        await_pending_opfs_release().await;
        Ok(())
    }

    /// Open a database at the given path with sqlite3mc ChaCha20 encryption
    /// (`PRAGMA cipher = 'chacha20';` BEFORE `PRAGMA key = "x'<64-hex>'";`,
    /// rollback journal `DELETE` so closed transactions release OPFS SAH slots; never `WAL`).
    pub fn open(db_path: &str, key: &str) -> Result<Self, WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(WasmSqliteError::Serialization(
                "database key must be 64 hexadecimal characters".into(),
            ));
        }
        let decoded_key = Zeroizing::new(
            hex::decode(key)
                .map_err(|e| WasmSqliteError::Serialization(format!("invalid hex key: {e}")))?,
        );
        let mut key_bytes = Zeroizing::new([0u8; 32]);
        key_bytes.copy_from_slice(&decoded_key);
        drop(decoded_key);

        if OPEN_DATABASES.with(|paths| paths.borrow().contains(db_path)) {
            return Err(WasmSqliteError::duplicate_worker_ownership(
                "Protected database already has a live owner in this Worker",
            ));
        }
        let c_path =
            CString::new(db_path).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        let mut db: *mut sqlite3 = std::ptr::null_mut();

        // SAFETY: `c_path` and `ENCRYPTED_OPFS_VFS_NAME` are valid NUL-terminated C strings, and
        // `&mut db` is a valid out-pointer to a local `*mut sqlite3`.
        let ret = unsafe {
            sqlite3_open_v2(
                c_path.as_ptr().cast(),
                &mut db as *mut _,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                ENCRYPTED_OPFS_VFS_NAME.as_ptr().cast(),
            )
        };

        if ret != SQLITE_OK || db.is_null() {
            let mut effective_code = ret;
            let mut detail = String::from("Failed to open database");
            if !db.is_null() {
                // SAFETY: `db` is a non-null error handle allocated by `sqlite3_open_v2`; reading
                // `sqlite3_extended_errcode` and `sqlite3_errmsg` before `sqlite3_close(db)` copies
                // the diagnostic immediately and prevents leaking the handle.
                unsafe {
                    let ext = sqlite3_extended_errcode(db);
                    if ext != 0 && (ext & 0xff) == (ret & 0xff) {
                        effective_code = ext;
                    }
                    let ptr = sqlite3_errmsg(db);
                    if !ptr.is_null() {
                        let msg = std::ffi::CStr::from_ptr(ptr.cast()).to_string_lossy();
                        if !msg.is_empty() {
                            detail = format!("Failed to open database: {msg}");
                        }
                    }
                    sqlite3_close(db);
                }
            }
            return Err(WasmSqliteError::sqlite(effective_code, detail));
        }

        OPEN_DATABASES.with(|paths| {
            paths.borrow_mut().insert(db_path.to_owned());
        });
        let conn = Self {
            db,
            db_path: db_path.to_owned(),
            stmt_cache: std::cell::RefCell::new(std::collections::HashMap::new()),
            stmt_cache_hits: std::cell::Cell::new(0),
            stmt_cache_misses: std::cell::Cell::new(0),
        };

        // Canonical WASM sqlite3mc pragma order:
        // 1. PRAGMA cipher = 'chacha20';
        // 2. PRAGMA key = "x'<64-hex>'";
        // 3. PRAGMA page_size = 4096;
        // 4. PRAGMA journal_mode = DELETE; (releases journal SAH slot after commit; never WAL)
        // 5. PRAGMA synchronous = FULL;
        // sqlite-wasm-vfs 0.3.0 reports LockLevel::None on fresh opens for hot-journal
        // recovery and flushes the OPFS slot header when unlinking the rollback journal;
        // opfs_sector512_vfs keeps JOURNAL_HDR_SZ = 512 != page_size so sqlite3mc never
        // encrypts multi-chunk rollback journal headers.
        let init_pragmas = Zeroizing::new(catbird_mls::storage::wasm_sqlite3mc_init_pragmas(
            &key_bytes,
        ));
        drop(key_bytes);
        let pragma_res = conn.exec_raw_secret(&init_pragmas);
        drop(init_pragmas);
        pragma_res?;
        // Keep temporary B-trees in RAM and give the page cache 16 MiB so OPFS SAH
        // reads/sorts avoid redundant encrypted page reads without altering durability.
        conn.exec_raw("PRAGMA temp_store = MEMORY; PRAGMA cache_size = -16384;")?;
        // Force key validation now, before callers can reserve remote work.
        conn.exec_raw("SELECT count(*) FROM sqlite_master;")?;
        // Ensure the unified 15-table schema (`Spec §6.1`) and enforce the
        // `LOCAL_STATE_FORMAT_VERSION` + `CHAT_DATA_GENERATION` cutover gate.
        conn.enforce_local_state_generation_on_open()?;
        conn.rewrite_legacy_space_uris_on_open()?;

        Ok(conn)
    }

    /// Test-only inspection hook for statement cache size and `(hits, misses)` counters.
    #[doc(hidden)]
    pub fn stmt_cache_stats_for_test(&self) -> (usize, u64, u64) {
        (
            self.stmt_cache.borrow().len(),
            self.stmt_cache_hits.get(),
            self.stmt_cache_misses.get(),
        )
    }

    /// Test-only inspection hook returning `sqlite3_total_changes` on this connection.
    #[doc(hidden)]
    pub fn total_changes_for_test(&self) -> i32 {
        // SAFETY: `self.db` is a valid open `sqlite3*` handle for the lifetime of `self`.
        unsafe { sqlite3_total_changes(self.db) }
    }

    /// Open `db_path`, or if it belongs to an unsupported pre-cutover generation
    /// (e.g. a `0x004D` database), unlink it from OPFS and open a clean database
    /// stamped with [`crate::protocol::CHAT_DATA_GENERATION`].
    ///
    /// Returns `(conn, was_reset)`.
    pub fn open_or_reset_unsupported(
        db_path: &str,
        key: &str,
    ) -> Result<(Self, bool), WasmSqliteError> {
        match Self::open(db_path, key) {
            Ok(conn) => Ok((conn, false)),
            Err(WasmSqliteError::UnsupportedDataGeneration(_)) => {
                Self::delete_opfs_database(db_path)?;
                Ok((Self::open(db_path, key)?, true))
            }
            Err(other) => Err(other),
        }
    }

    fn count_user_tables(&self) -> Result<usize, WasmSqliteError> {
        let count = self
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                &[],
                &[],
                |row| Ok(row.i64(0)),
            )?
            .unwrap_or(0);
        Ok(usize::try_from(count).unwrap_or(0))
    }

    fn count_unified_schema_tables(&self) -> Result<usize, WasmSqliteError> {
        const _: () = assert!(crate::protocol::UNIFIED_SCHEMA_TABLE_COUNT == 15);
        let t = crate::protocol::UNIFIED_SCHEMA_TABLES;
        let params: [(i32, &str); 15] = [
            (1, t[0]),
            (2, t[1]),
            (3, t[2]),
            (4, t[3]),
            (5, t[4]),
            (6, t[5]),
            (7, t[6]),
            (8, t[7]),
            (9, t[8]),
            (10, t[9]),
            (11, t[10]),
            (12, t[11]),
            (13, t[12]),
            (14, t[13]),
            (15, t[14]),
        ];
        let count = self
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' \
                 AND name IN (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
                &params,
                &[],
                |row| Ok(row.i64(0)),
            )?
            .unwrap_or(0);
        Ok(usize::try_from(count).unwrap_or(0))
    }

    fn read_account_meta_raw(&self, key: &str) -> Result<Option<String>, WasmSqliteError> {
        self.query_row(
            "SELECT value_json FROM account_meta WHERE key = ?1",
            &[(1, key)],
            &[],
            |row| Ok(row.text_opt(0)),
        )
        .map(Option::flatten)
    }

    fn stamp_local_state_generation(&self) -> Result<(), WasmSqliteError> {
        let version = crate::protocol::LOCAL_STATE_FORMAT_VERSION.to_string();
        self.exec_with_text_params(
            "INSERT OR IGNORE INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, ?2, 0)",
            &[
                (1, crate::protocol::LOCAL_STATE_FORMAT_KEY),
                (2, version.as_str()),
            ],
        )?;
        self.exec_with_text_params(
            "INSERT OR IGNORE INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, ?2, 0)",
            &[
                (1, crate::protocol::CHAT_DATA_GENERATION_KEY),
                (2, crate::protocol::CHAT_DATA_GENERATION),
            ],
        )?;
        Ok(())
    }

    fn ensure_labyrinth_queue_order_indexes_on_open(&self) -> Result<(), WasmSqliteError> {
        if self
            .read_account_meta_raw(LABYRINTH_QUEUE_ORDER_INDEXES_MARKER_KEY)?
            .as_deref()
            == Some("1")
        {
            return Ok(());
        }
        self.transaction(|| -> Result<(), WasmSqliteError> {
            self.exec_raw("UPDATE labyrinth_queue SET seq = 0 WHERE seq < 0;")?;
            self.exec_raw(LABYRINTH_QUEUE_ORDER_INDEXES_DDL)?;
            self.exec_with_text_params(
                "INSERT OR REPLACE INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, '1', 0)",
                &[(1, LABYRINTH_QUEUE_ORDER_INDEXES_MARKER_KEY)],
            )?;
            Ok(())
        })
    }

    fn ensure_channel_delegation_leases_table_on_open(&self) -> Result<(), WasmSqliteError> {
        let present = self
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'channel_delegation_leases'",
                &[],
                &[],
                |row| Ok(row.i64(0)),
            )?
            .unwrap_or(0);
        if present > 0 {
            return Ok(());
        }
        self.transaction(|| {
            self.exec_raw(catbird_mls::storage::schema::CHANNEL_DELEGATION_LEASES_DDL)
        })
    }

    fn enforce_local_state_generation_on_open(&self) -> Result<(), WasmSqliteError> {
        let existing_user_tables = self.count_user_tables()?;
        let existing_unified_tables = self.count_unified_schema_tables()?;
        let (stored_format, stored_generation) =
            if existing_unified_tables == crate::protocol::UNIFIED_SCHEMA_TABLE_COUNT {
                (
                    self.read_account_meta_raw(crate::protocol::LOCAL_STATE_FORMAT_KEY)?,
                    self.read_account_meta_raw(crate::protocol::CHAT_DATA_GENERATION_KEY)?,
                )
            } else {
                (None, None)
            };

        match crate::protocol::validate_local_state_generation(
            existing_user_tables,
            existing_unified_tables,
            stored_format.as_deref(),
            stored_generation.as_deref(),
        )? {
            crate::protocol::LocalStateOpenAction::InitializeAndStamp => {
                self.transaction(|| -> Result<(), WasmSqliteError> {
                    self.exec_raw(catbird_mls::storage::UNIFIED_SCHEMA_DDL)?;
                    self.exec_raw(LABYRINTH_QUEUE_ORDER_INDEXES_DDL)?;
                    self.stamp_local_state_generation()?;
                    self.exec_with_text_params(
                        "INSERT OR REPLACE INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, '1', 0)",
                        &[(1, LABYRINTH_QUEUE_ORDER_INDEXES_MARKER_KEY)],
                    )?;
                    let verified_format =
                        self.read_account_meta_raw(crate::protocol::LOCAL_STATE_FORMAT_KEY)?;
                    let verified_generation =
                        self.read_account_meta_raw(crate::protocol::CHAT_DATA_GENERATION_KEY)?;
                    crate::protocol::validate_local_state_generation(
                        crate::protocol::UNIFIED_SCHEMA_TABLE_COUNT,
                        crate::protocol::UNIFIED_SCHEMA_TABLE_COUNT,
                        verified_format.as_deref(),
                        verified_generation.as_deref(),
                    )?;
                    Ok(())
                })?;
            }
            crate::protocol::LocalStateOpenAction::OpenExisting => {
                self.ensure_labyrinth_queue_order_indexes_on_open()?;
                self.ensure_channel_delegation_leases_table_on_open()?;
            }
        }
        Ok(())
    }

    /// Runs the one-time stored Space URI rewrite ([`Self::rewrite_legacy_space_uris`]) when the
    /// database is opened, before anything reads a stored URI. The rewrite and its marker
    /// commit together, so an interrupted run starts again on the next open.
    /// TODO: remove before beta.
    fn rewrite_legacy_space_uris_on_open(&self) -> Result<(), WasmSqliteError> {
        if self
            .read_account_meta_raw(
                catbird_mls::storage::space_uri_rewrite::SPACE_URI_REWRITE_MARKER_KEY,
            )?
            .is_some()
        {
            return Ok(());
        }
        self.transaction(|| {
            self.rewrite_legacy_space_uris(0)
                .map_err(|e| WasmSqliteError::Serialization(e.to_string()))
        })
    }

    /// Open an isolated in-memory unified SQLite database (`:memory:`) for
    /// deterministic WASM conformance replay (`T7-GOLDEN-50` / `Spec §6.1`).
    #[cfg(any(test, feature = "golden-conformance", feature = "test-support"))]
    pub fn open_in_memory(key: &str) -> Result<Self, WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(WasmSqliteError::Serialization(
                "database key must be 64 hexadecimal characters".into(),
            ));
        }
        let decoded_key = Zeroizing::new(
            hex::decode(key)
                .map_err(|e| WasmSqliteError::Serialization(format!("invalid hex key: {e}")))?,
        );
        let mut key_bytes = Zeroizing::new([0u8; 32]);
        key_bytes.copy_from_slice(&decoded_key);
        drop(decoded_key);

        let mut db: *mut sqlite3 = std::ptr::null_mut();
        // SAFETY: `c":memory:"` is a static NUL-terminated C string, `&mut db` is a valid out-
        // pointer, and `std::ptr::null()` selects SQLite's default VFS.
        let ret = unsafe {
            sqlite3_open_v2(
                c":memory:".as_ptr().cast(),
                &mut db as *mut _,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
                std::ptr::null(),
            )
        };
        if ret != SQLITE_OK || db.is_null() {
            if !db.is_null() {
                // SAFETY: `db` was allocated by `sqlite3_open_v2` and is not yet owned by `Self`.
                unsafe {
                    sqlite3_close(db);
                }
            }
            return Err(WasmSqliteError::sqlite(
                ret,
                "Failed to open in-memory database",
            ));
        }

        let conn = Self {
            db,
            db_path: ":memory:".to_owned(),
            stmt_cache: std::cell::RefCell::new(std::collections::HashMap::new()),
            stmt_cache_hits: std::cell::Cell::new(0),
            stmt_cache_misses: std::cell::Cell::new(0),
        };
        let init_pragmas = Zeroizing::new(catbird_mls::storage::wasm_sqlite3mc_init_pragmas(
            &key_bytes,
        ));
        drop(key_bytes);
        let _ = conn.exec_raw_secret(&init_pragmas);
        drop(init_pragmas);
        conn.exec_raw("SELECT count(*) FROM sqlite_master;")?;
        conn.exec_raw(catbird_mls::storage::UNIFIED_SCHEMA_DDL)?;
        conn.exec_raw(LABYRINTH_QUEUE_ORDER_INDEXES_DDL)?;
        conn.stamp_local_state_generation()?;
        conn.exec_with_text_params(
            "INSERT OR REPLACE INTO account_meta(key, value_json, updated_at_ms) VALUES(?1, '1', 0)",
            &[(1, LABYRINTH_QUEUE_ORDER_INDEXES_MARKER_KEY)],
        )?;
        Ok(conn)
    }

    /// Synchronous transaction on this shared connection. Never await inside
    /// the closure: the OPFS connection belongs to a single Worker.
    /// Nested transactions fail before running the closure.
    pub fn transaction<T, E>(&self, operation: impl FnOnce() -> Result<T, E>) -> Result<T, E>
    where
        E: From<WasmSqliteError>,
    {
        self.exec_raw("BEGIN IMMEDIATE").map_err(E::from)?;
        struct Rollback<'a>(&'a SqliteConn, bool);
        impl Drop for Rollback<'_> {
            fn drop(&mut self) {
                if self.1 {
                    let _ = self.0.exec_raw("ROLLBACK");
                }
            }
        }
        let mut rollback = Rollback(self, true);
        let value = operation()?;
        self.exec_raw("COMMIT").map_err(E::from)?;
        rollback.1 = false;
        Ok(value)
    }

    /// Refuse to certify uncommitted data; completed FULL-synchronous SQLite
    /// transactions already request the VFS durability barrier. Flush any
    /// remaining cache pages and propagate locked/storage errors.
    pub fn ensure_durable(&self) -> Result<(), WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        // SAFETY: `self.db` is a valid open `sqlite3*` handle for the lifetime of `self`.
        if unsafe { sqlite3_get_autocommit(self.db) } == 0 {
            return Err(WasmSqliteError::opfs_lock_contention(
                SQLITE_BUSY,
                "durability requested inside an open transaction",
            ));
        }
        // SAFETY: `self.db` is a valid open `sqlite3*` handle in autocommit mode.
        let result = unsafe { sqlite3_db_cacheflush(self.db) };
        if result != SQLITE_OK {
            return Err(self.last_error(result));
        }
        Ok(())
    }

    /// Execute a SQL statement with no parameters and no result.
    pub fn exec_raw(&self, sql: &str) -> Result<(), WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let c_sql = CString::new(sql).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        // SAFETY: `self.db` is an open `sqlite3*`, `c_sql` is NUL-terminated, and optional
        // callback/errmsg pointers are null (accepted by `sqlite3_exec`).
        let ret = unsafe {
            sqlite3_exec(
                self.db,
                c_sql.as_ptr().cast(),
                None,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK {
            return Err(self.last_error(ret));
        }
        Ok(())
    }

    /// Execute a SQL statement containing secret key material (such as `PRAGMA key`)
    /// using a `Zeroizing` NUL-terminated buffer so the copy passed to C SQLite is
    /// wiped immediately after `sqlite3_exec` returns, even on error paths.
    fn exec_raw_secret(&self, sql: &str) -> Result<(), WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        if sql.as_bytes().contains(&0) {
            return Err(WasmSqliteError::Serialization(
                "interior NUL byte in SQL statement".into(),
            ));
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(sql.len() + 1));
        buf.extend_from_slice(sql.as_bytes());
        buf.push(0);
        // SAFETY: `self.db` is an open `sqlite3*`, `buf` contains no interior NULs and is
        // NUL-terminated, and optional callback/errmsg pointers are null.
        let ret = unsafe {
            sqlite3_exec(
                self.db,
                buf.as_ptr().cast(),
                None,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        drop(buf);
        if ret != SQLITE_OK {
            return Err(self.last_error(ret));
        }
        Ok(())
    }

    /// Read a value by key from `openmls_kv` (default scope `""`, version `1`).
    pub fn get(&self, storage_key: &[u8]) -> Result<Option<Vec<u8>>, WasmSqliteError> {
        self.kv_get_scoped(1, "", storage_key)
    }

    /// Upsert a key-value pair into `openmls_kv` (default scope `""`, version `1`).
    pub fn put(&self, storage_key: &[u8], value: &[u8]) -> Result<(), WasmSqliteError> {
        self.kv_put_scoped(1, "", storage_key, value)
    }

    /// Delete a key from `openmls_kv` (default scope `""`, version `1`).
    pub fn remove(&self, storage_key: &[u8]) -> Result<(), WasmSqliteError> {
        self.kv_delete_scoped(1, "", storage_key)
    }

    /// Compile `sql` into a raw `sqlite3_stmt*` using byte slices (no `CString` allocation),
    /// rejecting interior NUL bytes to preserve legacy `CString::new` error semantics.
    fn prepare_raw(&self, sql: &str) -> Result<*mut sqlite3_stmt, WasmSqliteError> {
        if sql.as_bytes().contains(&0) {
            return Err(WasmSqliteError::Serialization(
                "SQL contains interior NUL byte".into(),
            ));
        }
        let sql_len = sqlite_len_i32(sql.len())?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();
        // SAFETY: `self.db` is an open `sqlite3*`, `sql.as_ptr()` is valid for `sql_len` bytes,
        // and `&mut raw_stmt` is a valid out-pointer.
        let ret = unsafe {
            sqlite3_prepare_v2(
                self.db,
                sql.as_ptr().cast(),
                sql_len,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK || raw_stmt.is_null() {
            return Err(self.last_error(ret));
        }
        Ok(raw_stmt)
    }

    /// Check out a prepared statement from `self.stmt_cache`, or prepare it once via
    /// `prepare_raw`.
    fn prepare_cached<'conn, 'bind>(
        &'conn self,
        sql: &str,
    ) -> Result<PreparedStmt<'conn, 'bind>, WasmSqliteError> {
        if let Some(stmt) = self.stmt_cache.borrow_mut().remove(sql) {
            self.stmt_cache_hits
                .set(self.stmt_cache_hits.get().saturating_add(1));
            return Ok(PreparedStmt {
                conn: self,
                sql_key: Some(sql.to_owned()),
                stmt,
                _bound: std::marker::PhantomData,
            });
        }
        let raw_stmt = self.prepare_raw(sql)?;
        self.stmt_cache_misses
            .set(self.stmt_cache_misses.get().saturating_add(1));
        Ok(PreparedStmt {
            conn: self,
            sql_key: Some(sql.to_owned()),
            stmt: raw_stmt,
            _bound: std::marker::PhantomData,
        })
    }

    /// Prepare a one-shot statement that bypasses `stmt_cache` (used for dynamic
    /// `IN (...)` batch deletes so variable placeholder counts never pollute the cache).
    fn prepare_uncached<'conn, 'bind>(
        &'conn self,
        sql: &str,
    ) -> Result<PreparedStmt<'conn, 'bind>, WasmSqliteError> {
        let raw_stmt = self.prepare_raw(sql)?;
        Ok(PreparedStmt {
            conn: self,
            sql_key: None,
            stmt: raw_stmt,
            _bound: std::marker::PhantomData,
        })
    }

    /// Prepare `sql` (reusing `self.stmt_cache`) and bind text, integer, and BLOB parameters
    /// at their 1-based indices using `SQLITE_STATIC` for borrowed slices.
    fn prepare_and_bind<'conn, 'bind>(
        &'conn self,
        sql: &str,
        text_params: &[(i32, &'bind str)],
        int_params: &[(i32, i64)],
        blob_params: &[(i32, &'bind [u8])],
    ) -> Result<PreparedStmt<'conn, 'bind>, WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let stmt = self.prepare_cached(sql)?;
        for &(idx, val) in text_params {
            bind_text_static(self, stmt.stmt, idx, val)?;
        }
        for &(idx, val) in int_params {
            bind_int64(self, stmt.stmt, idx, val)?;
        }
        for &(idx, val) in blob_params {
            bind_blob_static(self, stmt.stmt, idx, val)?;
        }
        Ok(stmt)
    }

    /// Execute a prepared and bound statement expected to complete with `SQLITE_DONE`.
    fn exec_bound(&self, stmt: PreparedStmt<'_, '_>) -> Result<(), WasmSqliteError> {
        // SAFETY: `stmt.stmt` is prepared and all parameters are bound.
        let step = unsafe { sqlite3_step(stmt.stmt) };
        if step != SQLITE_DONE {
            return Err(self.last_error(step));
        }
        Ok(())
    }

    /// Step all rows from a prepared and bound statement, mapping each `SQLITE_ROW` via `read_row`.
    fn step_rows<T>(
        &self,
        stmt: PreparedStmt<'_, '_>,
        mut read_row: impl FnMut(&SqliteRow<'_>) -> Result<T, WasmSqliteError>,
    ) -> Result<Vec<T>, WasmSqliteError> {
        let mut rows = Vec::new();
        loop {
            // SAFETY: `stmt.stmt` is prepared and all parameters are bound.
            let step = unsafe { sqlite3_step(stmt.stmt) };
            if step == SQLITE_ROW {
                let row = SqliteRow::from_stmt(&stmt);
                rows.push(read_row(&row)?);
            } else if step == SQLITE_DONE {
                break;
            } else {
                return Err(self.last_error(step));
            }
        }
        Ok(rows)
    }

    /// Step at most one row from a prepared and bound statement, mapping `SQLITE_ROW` via `read_row`.
    fn step_one<T>(
        &self,
        stmt: PreparedStmt<'_, '_>,
        read_row: impl FnOnce(&SqliteRow<'_>) -> Result<T, WasmSqliteError>,
    ) -> Result<Option<T>, WasmSqliteError> {
        // SAFETY: `stmt.stmt` is prepared and all parameters are bound.
        let step = unsafe { sqlite3_step(stmt.stmt) };
        if step == SQLITE_ROW {
            let row = SqliteRow::from_stmt(&stmt);
            Ok(Some(read_row(&row)?))
        } else if step == SQLITE_DONE {
            Ok(None)
        } else {
            Err(self.last_error(step))
        }
    }

    /// Execute a cached query and map each row through `decode` using typed column readers.
    fn query_map<T>(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
        int_params: &[(i32, i64)],
        decode: impl FnMut(&SqliteRow<'_>) -> Result<T, WasmSqliteError>,
    ) -> Result<Vec<T>, WasmSqliteError> {
        let stmt = self.prepare_and_bind(sql, text_params, int_params, &[])?;
        self.step_rows(stmt, decode)
    }

    /// Execute a cached query expecting at most one row and map it through `decode`.
    fn query_row<T>(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
        int_params: &[(i32, i64)],
        decode: impl FnOnce(&SqliteRow<'_>) -> Result<T, WasmSqliteError>,
    ) -> Result<Option<T>, WasmSqliteError> {
        let stmt = self.prepare_and_bind(sql, text_params, int_params, &[])?;
        self.step_one(stmt, decode)
    }

    /// Execute an uncached `DELETE ... IN (...)` batch over `items` in chunks of at most
    /// `DELETE_BATCH_MAX_VARS` total SQL bind variables.
    fn exec_uncached_batch_delete(
        &self,
        prefix_sql: &str,
        fixed_prefix_param: Option<&str>,
        items: &[String],
    ) -> Result<(), WasmSqliteError> {
        if items.is_empty() {
            return Ok(());
        }
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let first_item_idx = if fixed_prefix_param.is_some() { 2 } else { 1 };
        let chunk_size = if fixed_prefix_param.is_some() {
            DELETE_BATCH_MAX_VARS - 1
        } else {
            DELETE_BATCH_MAX_VARS
        };
        for chunk in items.chunks(chunk_size) {
            let mut sql = String::with_capacity(prefix_sql.len() + chunk.len() * 5 + 2);
            sql.push_str(prefix_sql);
            sql.push('(');
            for offset in 0..chunk.len() {
                if offset > 0 {
                    sql.push(',');
                }
                let param_idx = first_item_idx + offset;
                use std::fmt::Write as _;
                let _ = write!(&mut sql, "?{param_idx}");
            }
            sql.push(')');

            let stmt = self.prepare_uncached(&sql)?;
            if let Some(fixed) = fixed_prefix_param {
                bind_text_static(self, stmt.stmt, 1, fixed)?;
            }
            for (offset, item) in chunk.iter().enumerate() {
                let param_idx = i32::try_from(first_item_idx + offset).map_err(|_| {
                    WasmSqliteError::sqlite(SQLITE_RANGE, "batch delete parameter index overflow")
                })?;
                bind_text_static(self, stmt.stmt, param_idx, item)?;
            }
            self.exec_bound(stmt)?;
        }
        Ok(())
    }

    /// Scoped read on `(version, scope, key_bytes)` in unified `openmls_kv`.
    pub fn kv_get_scoped(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, WasmSqliteError> {
        const SQL: &str =
            "SELECT value_bytes FROM openmls_kv WHERE version = ?1 AND scope = ?2 AND key_bytes = ?3";
        let stmt =
            self.prepare_and_bind(SQL, &[(2, scope)], &[(1, i64::from(version))], &[(3, key)])?;
        self.step_one(stmt, |row| Ok(row.blob(0)))
    }

    /// Scoped upsert on `(version, scope, key_bytes, value_bytes)` in unified `openmls_kv`.
    pub fn kv_put_scoped(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), WasmSqliteError> {
        self.exec_with_text_int_blob_params(
            "INSERT OR REPLACE INTO openmls_kv (version, scope, key_bytes, value_bytes) VALUES (?1, ?2, ?3, ?4)",
            &[(2, scope)],
            &[(1, i64::from(version))],
            &[(3, key), (4, value)],
        )
    }

    /// Scoped delete on `(version, scope, key_bytes)` in unified `openmls_kv`.
    pub fn kv_delete_scoped(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<(), WasmSqliteError> {
        self.exec_with_text_int_blob_params(
            "DELETE FROM openmls_kv WHERE version = ?1 AND scope = ?2 AND key_bytes = ?3",
            &[(2, scope)],
            &[(1, i64::from(version))],
            &[(3, key)],
        )
    }

    /// List all `key_bytes` in `(version, scope)` in unified `openmls_kv`.
    pub fn kv_list_keys_scoped(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, WasmSqliteError> {
        self.query_map(
            "SELECT key_bytes FROM openmls_kv WHERE version = ?1 AND scope = ?2 ORDER BY key_bytes ASC",
            &[(2, scope)],
            &[(1, i64::from(version))],
            |row| Ok(row.blob(0)),
        )
    }

    /// List all `(key_bytes, value_bytes)` in `(version, scope)` in unified `openmls_kv`.
    pub fn kv_list_entries_scoped(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, WasmSqliteError> {
        self.query_map(
            "SELECT key_bytes, value_bytes FROM openmls_kv WHERE version = ?1 AND scope = ?2 ORDER BY key_bytes ASC",
            &[(2, scope)],
            &[(1, i64::from(version))],
            |row| Ok((row.blob(0), row.blob(1))),
        )
    }

    /// Count all rows in `openmls_kv`.
    pub fn kv_count_all_rows(&self) -> Result<usize, WasmSqliteError> {
        let count = self
            .query_row("SELECT COUNT(*) FROM openmls_kv", &[], &[], |row| {
                Ok(row.i64(0))
            })?
            .unwrap_or(0);
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// Prepare a SQL statement, bind text parameters, execute, and return nothing.
    ///
    /// `params` is a list of `(index, value)` pairs where index is 1-based.
    pub fn exec_with_text_params(
        &self,
        sql: &str,
        params: &[(i32, &str)],
    ) -> Result<(), WasmSqliteError> {
        self.exec_with_text_int_blob_params(sql, params, &[], &[])
    }

    /// Prepare a SQL statement, bind text and integer parameters, execute.
    pub fn exec_with_mixed_params(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
        int_params: &[(i32, i64)],
    ) -> Result<(), WasmSqliteError> {
        self.exec_with_text_int_blob_params(sql, text_params, int_params, &[])
    }

    /// Prepare a SQL statement, bind text and blob parameters, execute.
    /// Exec a statement with text + int + blob params. Each `(idx, value)`
    /// tuple binds the value at the 1-based SQL placeholder index.
    /// Indices must be globally unique across the three slices.
    ///
    /// Used by the encrypted message insert path which needs to bind the
    /// row's text columns (id, conv, ...), int columns (sequence, epoch,
    /// payload_key_version), and BLOB columns (payload_encrypted,
    /// entry_hmac) in a single statement.
    pub fn exec_with_text_int_blob_params(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
        int_params: &[(i32, i64)],
        blob_params: &[(i32, &[u8])],
    ) -> Result<(), WasmSqliteError> {
        let stmt = self.prepare_and_bind(sql, text_params, int_params, blob_params)?;
        self.exec_bound(stmt)
    }

    pub fn exec_with_text_and_blob_params(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
        blob_params: &[(i32, &[u8])],
    ) -> Result<(), WasmSqliteError> {
        self.exec_with_text_int_blob_params(sql, text_params, &[], blob_params)
    }

    /// Query rows with text params. Returns column values as strings for each row.
    pub fn query_text(
        &self,
        sql: &str,
        params: &[(i32, &str)],
        col_count: usize,
    ) -> Result<Vec<Vec<Option<String>>>, WasmSqliteError> {
        self.query_text_mixed(sql, params, &[], col_count)
    }

    /// Query rows with mixed text/int params. Returns column values as strings.
    pub fn query_text_mixed(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
        int_params: &[(i32, i64)],
        col_count: usize,
    ) -> Result<Vec<Vec<Option<String>>>, WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let _ = sqlite_col_idx(col_count)?;
        self.query_map(sql, text_params, int_params, |row| {
            let mut cols = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let col = sqlite_col_idx(i)?;
                cols.push(row.text_opt(col));
            }
            Ok(cols)
        })
    }

    /// Query rows with text + int params, returning a heterogeneous row
    /// shape where some columns are textual and some are BLOBs.
    ///
    /// `blob_cols` is the set of column indices (0-based) that should be
    /// decoded as raw BLOBs via `sqlite3_column_blob`. Every other
    /// column up to `col_count` is read as UTF-8 text via
    /// `sqlite3_column_text`. Each row is returned as a vector of
    /// `(Option<String>, Option<Vec<u8>>)` where exactly one side of the
    /// tuple is populated per column.
    ///
    /// Used by the message read path so the same SELECT can pull metadata
    /// (id, sender_did, ...) plus the encrypted `payload_encrypted` /
    /// `entry_hmac` BLOBs in a single statement.
    pub fn query_text_int_blob(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
        int_params: &[(i32, i64)],
        col_count: usize,
        blob_cols: &[usize],
    ) -> Result<Vec<Vec<(Option<String>, Option<Vec<u8>>)>>, WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let _ = sqlite_col_idx(col_count)?;
        let mut blob_mask: u64 = 0;
        for &col_idx in blob_cols {
            if col_idx < 64 {
                blob_mask |= 1u64 << col_idx;
            }
        }
        self.query_map(sql, text_params, int_params, |row| {
            let mut cols = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let col = sqlite_col_idx(i)?;
                let is_blob = if i < 64 {
                    (blob_mask & (1u64 << i)) != 0
                } else {
                    blob_cols.contains(&i)
                };
                if is_blob {
                    // Preserve empty/null -> None semantics of the legacy helper.
                    let blob = row.blob_opt(col).filter(|b| !b.is_empty());
                    cols.push((None, blob));
                } else {
                    cols.push((row.text_opt(col), None));
                }
            }
            Ok(cols)
        })
    }

    /// Query that returns blob data from column 0.
    pub fn query_blob(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
    ) -> Result<Option<Vec<u8>>, WasmSqliteError> {
        self.query_row(sql, text_params, &[], |row| Ok(row.blob(0)))
    }

    /// Check if a row exists (returns true if query returns at least one row).
    pub fn exists(&self, sql: &str, params: &[(i32, &str)]) -> Result<bool, WasmSqliteError> {
        self.query_row(sql, params, &[], |_| Ok(()))
            .map(|row| row.is_some())
    }

    /// The stored message `message_id`, whatever its conversation or seq.
    pub fn get_message(
        &self,
        message_id: &str,
    ) -> Result<Option<catbird_mls::storage::MessageRow>, catbird_mls::MLSError> {
        self.query_row(
            "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, sender_device_id, plaintext_json, created_at_ms, is_own \
             FROM messages WHERE message_id = ?1",
            &[(1, message_id)],
            &[],
            |row| Ok(decode_message_row(row)),
        )
        .map_err(map_wasm_mls_err)
    }

    /// List all `(key, value_json)` rows in `account_meta` whose key starts with `prefix`.
    pub fn list_account_meta_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, String)>, catbird_mls::MLSError> {
        let rows = self
            .query_text(
                "SELECT key, value_json FROM account_meta \
                 WHERE substr(key, 1, length(?1)) = ?1 ORDER BY key ASC",
                &[(1, prefix)],
                2,
            )
            .map_err(map_wasm_mls_err)?;
        Ok(rows
            .into_iter()
            .filter_map(|mut r| {
                let value = r.pop().flatten()?;
                let key = r.pop().flatten()?;
                Some((key, value))
            })
            .collect())
    }

    /// Upgrade earlier browser databases that removed display rows but retained receipt-backed
    /// decrypted frames. The caller commits the scrub and its completion flag together.
    pub fn repair_legacy_erasure_evidence(&self, ts: i64) -> Result<(), catbird_mls::MLSError> {
        use catbird_mls::client::deletion_authority::AppliedAccountDeletion;
        use catbird_mls::storage::driver_wasm::WasmSqlBackend;
        use catbird_mls::MLSError;
        const DONE: &str = "browser.deletion_evidence_scrub_v2";
        if self.get_account_meta(DONE)?.as_deref() == Some("1") {
            return Ok(());
        }
        let prefix = "native.account_deleted:";
        let rows: Vec<(String, Vec<u8>)> = if let Some(upper) = prefix_upper_bound_str(prefix) {
            self.query_map(
                "SELECT state_key, value_bytes FROM labyrinth_state WHERE state_key >= ?1 AND state_key < ?2",
                &[(1, prefix), (2, &upper)],
                &[],
                |row| Ok((row.text(0), row.blob(1))),
            )
            .map_err(map_wasm_mls_err)?
        } else {
            self.query_map(
                "SELECT state_key, value_bytes FROM labyrinth_state WHERE state_key >= ?1",
                &[(1, prefix)],
                &[],
                |row| Ok((row.text(0), row.blob(1))),
            )
            .map_err(map_wasm_mls_err)?
        };
        for (state_key, value_bytes) in rows {
            let (cid, did) = state_key
                .strip_prefix(prefix)
                .and_then(|s| s.find(":did:").map(|n| (&s[..n], &s[n + 1..])))
                .ok_or_else(|| MLSError::Internal("invalid stored deletion key".into()))?;
            let marker = AppliedAccountDeletion::decode(&value_bytes)
                .ok_or_else(|| MLSError::Internal("invalid stored deletion marker".into()))?;
            self.purge_covered_account_data(cid, did, &marker)?;
        }
        self.put_account_meta(DONE, "1", ts)
    }

    /// Rewrites stored alpha-form Space URIs (`at://{did}/space/...`) to `at:space/{did}/...`
    /// once per browser database. The browser counterpart of the native driver's rewrite in
    /// `catbird_mls::storage::driver_native`: same rows, plus the browser's own `wasm.*`
    /// bookkeeping and the backup status. Only local bookkeeping changes; signed or encrypted
    /// bytes, MLS state and message content are never touched. `open` runs it inside one
    /// transaction; any other caller must likewise commit the rewrite and its marker together.
    /// TODO: remove before beta.
    pub fn rewrite_legacy_space_uris(&self, ts: i64) -> Result<(), catbird_mls::MLSError> {
        use catbird_mls::storage::driver_wasm::WasmSqlBackend;
        use catbird_mls::storage::space_uri_rewrite::{
            from_legacy_space_uri, rewrite_json_space_uris, SPACE_URI_REWRITE_MARKER_KEY,
        };
        use catbird_mls::MLSError;
        use serde_json::Value;

        if self
            .get_account_meta(SPACE_URI_REWRITE_MARKER_KEY)?
            .is_some()
        {
            return Ok(());
        }
        let encode = |value: &Value| {
            serde_json::to_vec(value)
                .map_err(|e| MLSError::Internal(format!("space uri rewrite: {e}")))
        };
        // Rewrites one named top-level or nested string field, leaving the rest of the JSON alone.
        let rewrite_field = |value: &mut Value, pointer: &str| -> bool {
            let Some(slot) = value.pointer_mut(pointer) else {
                return false;
            };
            match slot.as_str().and_then(from_legacy_space_uri) {
                Some(new) => {
                    *slot = Value::String(new);
                    true
                }
                None => false,
            }
        };

        // conversations.space_uri: a plain Space URI column.
        let rows = self
            .query_text(
                "SELECT conversation_id, space_uri FROM conversations \
                 WHERE space_uri LIKE 'at://%/space/%'",
                &[],
                2,
            )
            .map_err(map_wasm_mls_err)?;
        for row in rows {
            let (Some(cid), Some(uri)) = (row[0].as_deref(), row[1].as_deref()) else {
                continue;
            };
            if let Some(new_uri) = from_legacy_space_uri(uri) {
                self.exec_with_text_params(
                    "UPDATE conversations SET space_uri = ?2 WHERE conversation_id = ?1",
                    &[(1, cid), (2, &new_uri)],
                )
                .map_err(map_wasm_mls_err)?;
            }
        }

        // pending_ops: the queued archive's `$.archive.space_uri`, nothing else in the payload.
        let rows = self
            .query_text(
                "SELECT op_kind, op_key, payload_json FROM pending_ops \
                 WHERE payload_json LIKE '%at://%/space/%'",
                &[],
                3,
            )
            .map_err(map_wasm_mls_err)?;
        for row in rows {
            let (Some(kind), Some(key), Some(raw)) =
                (row[0].as_deref(), row[1].as_deref(), row[2].as_deref())
            else {
                continue;
            };
            let Ok(mut value) = serde_json::from_str::<Value>(raw) else {
                continue;
            };
            if rewrite_field(&mut value, "/archive/space_uri") {
                self.exec_with_text_params(
                    "UPDATE pending_ops SET payload_json = ?3 WHERE op_kind = ?1 AND op_key = ?2",
                    &[(1, kind), (2, key), (3, &value.to_string())],
                )
                .map_err(map_wasm_mls_err)?;
            }
        }

        // labyrinth_queue: the outbox envelope's top-level `space_uri` only.
        let rows = self
            .query_text_int_blob(
                "SELECT item_id, payload_bytes FROM labyrinth_queue",
                &[],
                &[],
                2,
                &[1],
            )
            .map_err(map_wasm_mls_err)?;
        for row in rows {
            let (Some(item_id), Some(raw)) = (row[0].0.as_deref(), row[1].1.as_deref()) else {
                continue;
            };
            let Ok(mut value) = serde_json::from_slice::<Value>(raw) else {
                continue;
            };
            if rewrite_field(&mut value, "/space_uri") {
                self.exec_with_text_and_blob_params(
                    "UPDATE labyrinth_queue SET payload_bytes = ?2 WHERE item_id = ?1",
                    &[(1, item_id)],
                    &[(2, &encode(&value)?)],
                )
                .map_err(map_wasm_mls_err)?;
            }
        }

        // Space pins and writer revision floors (JSON keyed or valued by Space URI), and the
        // backup status, whose `mailbox_space_uri` is shown to the owner.
        let rows = self
            .query_text_int_blob(
                "SELECT state_key, value_bytes FROM labyrinth_state \
                 WHERE state_key = 'status_json' \
                 OR state_key LIKE 'wasm.placements:%' \
                 OR state_key LIKE 'wasm.writer_rev_floors:%' \
                 OR state_key LIKE 'native.placements:%' \
                 OR state_key LIKE 'native.writer_rev_floors:%'",
                &[],
                &[],
                2,
                &[1],
            )
            .map_err(map_wasm_mls_err)?;
        for row in rows {
            let (Some(state_key), Some(raw)) = (row[0].0.as_deref(), row[1].1.as_deref()) else {
                continue;
            };
            let Ok(mut value) = serde_json::from_slice::<Value>(raw) else {
                continue;
            };
            if rewrite_json_space_uris(&mut value) {
                self.exec_with_text_and_blob_params(
                    "UPDATE labyrinth_state SET value_bytes = ?2 WHERE state_key = ?1",
                    &[(1, state_key)],
                    &[(2, &encode(&value)?)],
                )
                .map_err(map_wasm_mls_err)?;
            }
        }

        // account_meta: mailbox placement request values (whole JSON), and the two journals
        // that later become archive queue items unchanged: a send journal's
        // `$.archive.space_uri` and a staged C33 opening's top-level `space_uri`. The signed
        // request body, frame, receipt and attestation in them are left as they are.
        let rows = self
            .query_text(
                "SELECT key, value_json FROM account_meta \
                 WHERE key LIKE 'direct_request_value_v2:labyrinthMailboxPlacement:%' \
                 OR key LIKE 'c33_pending_opening:%' \
                 OR key LIKE 'application_send:%'",
                &[],
                2,
            )
            .map_err(map_wasm_mls_err)?;
        for row in rows {
            let (Some(key), Some(raw)) = (row[0].as_deref(), row[1].as_deref()) else {
                continue;
            };
            let Ok(mut value) = serde_json::from_str::<Value>(raw) else {
                continue;
            };
            let changed = if key.starts_with("c33_pending_opening:") {
                rewrite_field(&mut value, "/space_uri")
            } else if key.starts_with("application_send:") {
                rewrite_field(&mut value, "/archive/space_uri")
            } else {
                rewrite_json_space_uris(&mut value)
            };
            if changed {
                self.exec_with_text_params(
                    "UPDATE account_meta SET value_json = ?2 WHERE key = ?1",
                    &[(1, key), (2, &value.to_string())],
                )
                .map_err(map_wasm_mls_err)?;
            }
        }

        self.put_account_meta(SPACE_URI_REWRITE_MARKER_KEY, "1", ts)
    }

    pub fn all_conversation_ids(&self) -> Result<Vec<String>, catbird_mls::MLSError> {
        self.query_text(
            "SELECT conversation_id FROM conversations ORDER BY conversation_id",
            &[],
            1,
        )
        .map(|rows| rows.into_iter().flatten().flatten().collect())
        .map_err(map_wasm_mls_err)
    }

    /// Intake and acceptance both run under the same write transaction as the erasure.
    pub(crate) fn applied_deletion_marker(
        &self,
        cid: &str,
        did: &str,
    ) -> Result<
        Option<catbird_mls::client::deletion_authority::StoredAccountDeletion>,
        catbird_mls::MLSError,
    > {
        use catbird_mls::client::{chat_wire, deletion_authority::AppliedAccountDeletion};
        use catbird_mls::storage::driver_wasm::WasmSqlBackend;

        self.get_labyrinth_state(&chat_wire::account_deletion_key(cid, did))?
            .as_deref()
            .map(|raw| {
                AppliedAccountDeletion::decode(raw).ok_or_else(|| {
                    catbird_mls::MLSError::Cryptography("corrupt account deletion marker".into())
                })
            })
            .transpose()
    }

    /// One conversation's queued archive rows after `(seq, item_id)`, in that order.
    pub(crate) fn list_labyrinth_queue_after(
        &self,
        conversation_id: &str,
        after: Option<&(i64, String)>,
        limit: usize,
    ) -> Result<Vec<catbird_mls::storage::LabyrinthQueueRow>, catbird_mls::MLSError> {
        let (after_seq, after_item) = after.map_or((i64::MIN, ""), |(seq, id)| (*seq, id.as_str()));
        self.query_map(
            "SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms \
             FROM labyrinth_queue WHERE conversation_id = ?1 AND (seq, item_id) > (?2, ?3) \
             ORDER BY seq ASC, item_id ASC LIMIT ?4",
            &[(1, conversation_id), (3, after_item)],
            &[
                (2, after_seq),
                (4, i64::try_from(limit).unwrap_or(i64::MAX)),
            ],
            |row| Ok(decode_labyrinth_queue_row(row)),
        )
        .map_err(map_wasm_mls_err)
    }

    /// Drop one queued archive row of one conversation.
    pub(crate) fn dequeue_conversation_item(
        &self,
        conversation_id: &str,
        item_id: &str,
    ) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_params(
            "DELETE FROM labyrinth_queue WHERE conversation_id = ?1 AND item_id = ?2",
            &[(1, conversation_id), (2, item_id)],
        )
        .map_err(map_wasm_mls_err)
    }

    pub(crate) fn archive_frame_covered(
        &self,
        frame: &catbird_mls::client::QueuedLabyrinthArchivePayload,
    ) -> Result<bool, catbird_mls::MLSError> {
        let Some(marker) =
            self.applied_deletion_marker(&frame.conversation_id, &frame.sender_did)?
        else {
            return Ok(false);
        };
        let (seq, issued) = archive_frame_position(frame)?;
        Ok(marker.covers(seq, Some(issued)))
    }

    fn scrub_direct_request_openings(
        &self,
        cid: &str,
        did: &str,
        marker: &catbird_mls::client::deletion_authority::StoredAccountDeletion,
    ) -> Result<(), catbird_mls::MLSError> {
        use catbird_mls::client::QueuedLabyrinthArchivePayload;
        use catbird_mls::storage::driver_wasm::WasmSqlBackend;
        use catbird_mls::MLSError;

        let stage_key = format!("c33_pending_opening:{cid}");
        let stage = self
            .get_account_meta(&stage_key)?
            .filter(|raw| !raw.is_empty() && raw != "archived")
            .map(|raw| serde_json::from_str::<QueuedLabyrinthArchivePayload>(&raw))
            .transpose()?
            .filter(|frame| frame.conversation_id == cid && frame.sender_did == did);
        let stage_position = stage.as_ref().map(archive_frame_position).transpose()?;

        // The signed opening receipt, archived evidence, queued copy, and display row also
        // cover accepted requests whose pending frame was replaced by the "archived" sentinel.
        let rows = self.query_text(
            "WITH openings AS (
                SELECT r.request_id AS id, r.first_message_id AS mid,
                    COALESCE(CAST(s.value_bytes AS TEXT),
                        json_extract(CAST(e.value_bytes AS TEXT), '$.sequencer_receipt_json'),
                        json_extract(CAST(q.payload_bytes AS TEXT), '$.sequencer_receipt_json')) AS receipt,
                    COALESCE(m.seq, q.seq) AS seq, COALESCE(m.created_at_ms, q.created_at_ms) AS stamp
                FROM requests r
                LEFT JOIN labyrinth_state s ON s.state_key = 'c33_opening_receipt:' || ?1 || ':' || r.first_message_id
                LEFT JOIN labyrinth_state e ON e.state_key = 'native.message:' || ?1 || ':' || r.first_message_id
                LEFT JOIN labyrinth_queue q ON q.item_id = r.first_message_id AND q.conversation_id = ?1
                LEFT JOIN messages m ON m.message_id = r.first_message_id AND m.conversation_id = ?1
                WHERE r.conversation_id = ?1 AND r.sender_did = ?2 AND r.first_message_id IS NOT NULL
            ) SELECT id, mid, json_extract(receipt, '$.seq'), json_extract(receipt, '$.issued_at_ms'), seq, stamp
              FROM openings",
            &[(1, cid), (2, did)], 6,
        ).map_err(map_wasm_mls_err)?;
        for row in rows {
            let id = row[0]
                .as_deref()
                .ok_or_else(|| MLSError::Internal("missing request id".into()))?;
            let mid = row[1]
                .as_deref()
                .ok_or_else(|| MLSError::Internal("missing opening id".into()))?;
            let number = |index: usize| {
                row[index]
                    .as_deref()
                    .map(str::parse::<i64>)
                    .transpose()
                    .map_err(|_| MLSError::Internal("invalid stored opening coordinates".into()))
            };
            let staged = stage
                .as_ref()
                .filter(|frame| frame.message_id == mid)
                .and(stage_position);
            // A legacy display-only request whose originating frame was already removed has
            // unknown coordinates. The shared conservative rule holds that orphan preview.
            let seq = number(2)?
                .or(staged.map(|(seq, _)| seq))
                .or(number(4)?)
                .unwrap_or(0);
            let issued = number(3)?.or(staged.map(|(_, stamp)| stamp)).or(number(5)?);
            if marker.covers(seq, issued) {
                self.exec_with_text_params(
                    "UPDATE requests SET payload_json = '{}' WHERE request_id = ?1",
                    &[(1, id)],
                )
                .map_err(map_wasm_mls_err)?;
                self.delete_message(cid, mid)?;
                self.delete_labyrinth_state_key(&format!("native.message:{cid}:{mid}"))?;
                self.delete_labyrinth_state_key(
                    &catbird_mls::client::chat_wire::undecryptable_evidence_key(cid, mid),
                )?;
                self.delete_labyrinth_state_key(
                    &catbird_mls::client::chat_wire::unavailable_message_key(cid, mid),
                )?;
                self.dequeue_labyrinth_item(mid)?;
            }
        }
        if stage_position.is_some_and(|(seq, issued)| marker.covers(seq, Some(issued))) {
            self.delete_account_meta(&stage_key)?;
        }
        Ok(())
    }

    /// Erase display rows, archive evidence (including orphan frames), and queued copies in the
    /// caller's transaction. Prefer the verified receipt's issue time over local insertion time.
    pub fn purge_covered_account_data(
        &self,
        cid: &str,
        did: &str,
        marker: &catbird_mls::client::deletion_authority::StoredAccountDeletion,
    ) -> Result<(), catbird_mls::MLSError> {
        use catbird_mls::client::chat_wire;
        use catbird_mls::MLSError;

        self.scrub_direct_request_openings(cid, did, marker)?;

        let decode_candidate = |row: &SqliteRow<'_>| -> Result<
            (Option<String>, Option<i64>, Result<Option<i64>, ()>),
            WasmSqliteError,
        > {
            let id = row.text_opt(0);
            let seq = row.i64_strict_opt(1).ok().flatten();
            let issued = row.i64_strict_opt(2).map_err(|_| ());
            Ok((id, seq, issued))
        };
        let is_covered = |seq: Option<i64>,
                          issued: Result<Option<i64>, ()>|
         -> Result<bool, MLSError> {
            let seq = seq
                .ok_or_else(|| MLSError::Internal("missing deletion candidate sequence".into()))?;
            let issued = issued
                .map_err(|()| MLSError::Internal("invalid deletion candidate issue time".into()))?;
            Ok(marker.covers(seq, issued))
        };

        let message_rows = self
            .query_map(
                "SELECT m.message_id, m.seq, COALESCE( \
                    json_extract(CAST(s.value_bytes AS TEXT), '$.issued_at_ms'), \
                    json_extract(json_extract(CAST(e.value_bytes AS TEXT), '$.sequencer_receipt_json'), '$.issued_at_ms'), \
                    json_extract(CAST(u.value_bytes AS TEXT), '$.receipt.issuedAtMs'), m.created_at_ms) \
                 FROM messages m \
                 LEFT JOIN labyrinth_state s ON s.state_key = 'c33_opening_receipt:' || ?1 || ':' || m.message_id \
                 LEFT JOIN labyrinth_state e ON e.state_key = 'native.message:' || ?1 || ':' || m.message_id \
                 LEFT JOIN labyrinth_state u ON u.state_key = 'native.unavailable:' || ?1 || ':' || m.message_id \
                 WHERE m.conversation_id = ?1 AND m.sender_did = ?2",
                &[(1, cid), (2, did)],
                &[],
                decode_candidate,
            )
            .map_err(map_wasm_mls_err)?;

        let mut covered_message_ids: Vec<String> = Vec::new();
        let mut covered_state_keys: Vec<String> = Vec::new();
        for (id_opt, seq, issued) in message_rows {
            if is_covered(seq, issued)? {
                let id = id_opt.ok_or_else(|| MLSError::Internal("missing message id".into()))?;
                covered_state_keys.push(format!("native.message:{cid}:{id}"));
                covered_state_keys.push(chat_wire::unavailable_message_key(cid, &id));
                covered_state_keys.push(chat_wire::undecryptable_evidence_key(cid, &id));
                covered_message_ids.push(id);
            }
        }

        let prefix = format!("native.message:{cid}:");
        let evidence_rows = if let Some(upper) = prefix_upper_bound_str(&prefix) {
            self.query_map(
                "WITH frames AS ( \
                    SELECT state_key, json_extract(CAST(value_bytes AS TEXT), '$.sequencer_receipt_json') AS receipt \
                    FROM labyrinth_state WHERE state_key >= ?1 AND state_key < ?2 \
                 ) SELECT state_key, json_extract(receipt, '$.seq'), json_extract(receipt, '$.issued_at_ms') \
                 FROM frames WHERE substr(json_extract(receipt, '$.sender_device_did_url'), 1, length(?3)+1) = ?3 || '#'",
                &[(1, &prefix), (2, &upper), (3, did)],
                &[],
                decode_candidate,
            )
            .map_err(map_wasm_mls_err)?
        } else {
            self.query_map(
                "WITH frames AS ( \
                    SELECT state_key, json_extract(CAST(value_bytes AS TEXT), '$.sequencer_receipt_json') AS receipt \
                    FROM labyrinth_state WHERE state_key >= ?1 \
                 ) SELECT state_key, json_extract(receipt, '$.seq'), json_extract(receipt, '$.issued_at_ms') \
                 FROM frames WHERE substr(json_extract(receipt, '$.sender_device_did_url'), 1, length(?2)+1) = ?2 || '#'",
                &[(1, &prefix), (2, did)],
                &[],
                decode_candidate,
            )
            .map_err(map_wasm_mls_err)?
        };
        for (key_opt, seq, issued) in evidence_rows {
            if is_covered(seq, issued)? {
                let key = key_opt.ok_or_else(|| MLSError::Internal("missing frame key".into()))?;
                covered_state_keys.push(key);
            }
        }

        let queued_rows = self
            .query_map(
                "SELECT item_id, seq, COALESCE( \
                    json_extract(json_extract(CAST(payload_bytes AS TEXT), '$.sequencer_receipt_json'), '$.issued_at_ms'), \
                    json_extract(CAST(payload_bytes AS TEXT), '$.created_at_ms')) \
                 FROM labyrinth_queue WHERE conversation_id = ?1 AND json_extract(CAST(payload_bytes AS TEXT), '$.sender_did') = ?2",
                &[(1, cid), (2, did)],
                &[],
                decode_candidate,
            )
            .map_err(map_wasm_mls_err)?;
        let mut covered_queue_ids: Vec<String> = Vec::new();
        for (id_opt, seq, issued) in queued_rows {
            if is_covered(seq, issued)? {
                let id = id_opt.ok_or_else(|| MLSError::Internal("missing queue id".into()))?;
                covered_queue_ids.push(id);
            }
        }

        self.exec_uncached_batch_delete(
            "DELETE FROM messages WHERE conversation_id = ?1 AND message_id IN ",
            Some(cid),
            &covered_message_ids,
        )
        .map_err(map_wasm_mls_err)?;

        covered_state_keys.sort_unstable();
        covered_state_keys.dedup();
        self.exec_uncached_batch_delete(
            "DELETE FROM labyrinth_state WHERE state_key IN ",
            None,
            &covered_state_keys,
        )
        .map_err(map_wasm_mls_err)?;

        self.exec_uncached_batch_delete(
            "DELETE FROM labyrinth_queue WHERE item_id IN ",
            None,
            &covered_queue_ids,
        )
        .map_err(map_wasm_mls_err)?;

        Ok(())
    }

    /// Database path inside the OPFS SAH pool.
    pub fn db_path(&self) -> &str {
        &self.db_path
    }

    /// Delete one `labyrinth_state` row by key.
    pub fn delete_labyrinth_state_key(&self, state_key: &str) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_params(
            "DELETE FROM labyrinth_state WHERE state_key = ?1",
            &[(1, state_key)],
        )
        .map_err(map_wasm_mls_err)
    }

    /// Wipe all rows across all unified schema tables inside one immediate transaction.
    pub fn wipe_all_tables(&self) -> Result<(), catbird_mls::MLSError> {
        self.transaction(|| {
            self.exec_raw(catbird_mls::storage::schema::CHANNEL_DELEGATION_LEASES_DDL)?;
            for table in [
                "openmls_kv",
                "account_meta",
                "conversations",
                "messages",
                "requests",
                "participant_profiles",
                "group_metadata_cache",
                "epoch_secrets",
                "sequencer_receipts",
                "recovery_state",
                "pending_ops",
                "mutation_journal",
                "routing_cache",
                "labyrinth_state",
                "labyrinth_queue",
                "channel_delegation_leases",
            ] {
                self.exec_raw(&format!("DELETE FROM {table};"))?;
            }
            Ok::<(), WasmSqliteError>(())
        })
        .map_err(map_wasm_mls_err)?;
        self.ensure_durable().map_err(map_wasm_mls_err)
    }

    /// Read one persisted OD-1C channel delegation lease row keyed by `(member_did, channel_space_uri)`.
    pub fn get_channel_delegation_lease(
        &self,
        member_did: &str,
        channel_space_uri: &str,
    ) -> Result<Option<catbird_mls::workspaces::ChannelDelegationLeaseRecord>, catbird_mls::MLSError>
    {
        self.query_row(
            "SELECT member_did, channel_space_uri, group_did, last_verified_at_ms, \
                    lease_expires_at_ms, stale_allow_active, stale_grace_expires_at_ms, \
                    retry_after_until_ms, retry_after_seconds, outage_message, \
                    refresh_holder_id, refresh_slot_expires_at_ms, updated_at_ms \
             FROM channel_delegation_leases \
             WHERE member_did = ?1 AND channel_space_uri = ?2",
            &[(1, member_did), (2, channel_space_uri)],
            &[],
            decode_channel_delegation_lease_row,
        )
        .map_err(map_wasm_mls_err)
    }

    /// List all persisted OD-1C channel delegation lease rows for `member_did`.
    pub fn list_channel_delegation_leases(
        &self,
        member_did: &str,
    ) -> Result<Vec<catbird_mls::workspaces::ChannelDelegationLeaseRecord>, catbird_mls::MLSError>
    {
        self.query_map(
            "SELECT member_did, channel_space_uri, group_did, last_verified_at_ms, \
                    lease_expires_at_ms, stale_allow_active, stale_grace_expires_at_ms, \
                    retry_after_until_ms, retry_after_seconds, outage_message, \
                    refresh_holder_id, refresh_slot_expires_at_ms, updated_at_ms \
             FROM channel_delegation_leases \
             WHERE member_did = ?1 \
             ORDER BY updated_at_ms DESC, channel_space_uri ASC",
            &[(1, member_did)],
            &[],
            decode_channel_delegation_lease_row,
        )
        .map_err(map_wasm_mls_err)
    }

    /// Insert or replace one persisted OD-1C channel delegation lease row.
    pub fn upsert_channel_delegation_lease(
        &self,
        row: &catbird_mls::workspaces::ChannelDelegationLeaseRecord,
    ) -> Result<(), catbird_mls::MLSError> {
        let mut text_params: Vec<(i32, &str)> = vec![
            (1, row.member_did.as_str()),
            (2, row.channel_space_uri.as_str()),
            (3, row.group_did.as_str()),
        ];
        if let Some(ref msg) = row.outage_message {
            text_params.push((10, msg.as_str()));
        }
        if let Some(ref holder) = row.refresh_holder_id {
            text_params.push((11, holder.as_str()));
        }
        let mut int_params: Vec<(i32, i64)> = vec![
            (4, row.last_verified_at_ms),
            (5, row.lease_expires_at_ms),
            (6, i64::from(row.stale_allow_active)),
            (13, row.updated_at_ms),
        ];
        if let Some(v) = row.stale_grace_expires_at_ms {
            int_params.push((7, v));
        }
        if let Some(v) = row.retry_after_until_ms {
            int_params.push((8, v));
        }
        if let Some(v) = row.retry_after_seconds {
            int_params.push((9, v as i64));
        }
        if let Some(v) = row.refresh_slot_expires_at_ms {
            int_params.push((12, v));
        }
        self.exec_with_text_int_blob_params(
            "INSERT OR REPLACE INTO channel_delegation_leases ( \
                 member_did, channel_space_uri, group_did, last_verified_at_ms, \
                 lease_expires_at_ms, stale_allow_active, stale_grace_expires_at_ms, \
                 retry_after_until_ms, retry_after_seconds, outage_message, \
                 refresh_holder_id, refresh_slot_expires_at_ms, updated_at_ms \
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            &text_params,
            &int_params,
            &[],
        )
        .map_err(map_wasm_mls_err)
    }

    /// Delete one persisted OD-1C channel delegation lease row.
    pub fn delete_channel_delegation_lease(
        &self,
        member_did: &str,
        channel_space_uri: &str,
    ) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_params(
            "DELETE FROM channel_delegation_leases \
             WHERE member_did = ?1 AND channel_space_uri = ?2",
            &[(1, member_did), (2, channel_space_uri)],
        )
        .map_err(map_wasm_mls_err)
    }

    /// Atomically acquire the per-`(member_did, channel_space_uri)` cold-cache delegation refresh slot.
    pub fn try_acquire_delegation_refresh_slot(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        group_did: &str,
        holder_id: &str,
        now_ms: i64,
        slot_ttl_ms: i64,
    ) -> Result<catbird_mls::workspaces::DelegationRefreshSlotAcquisition, catbird_mls::MLSError>
    {
        let existing = self.get_channel_delegation_lease(member_did, channel_space_uri)?;
        let decision = catbird_mls::workspaces::evaluate_delegation_refresh_slot(
            existing.as_ref(),
            holder_id,
            now_ms,
            slot_ttl_ms,
        );
        if decision.acquired {
            let mut next =
                existing.unwrap_or_else(|| catbird_mls::workspaces::ChannelDelegationLeaseRecord {
                    member_did: member_did.to_owned(),
                    channel_space_uri: channel_space_uri.to_owned(),
                    group_did: group_did.to_owned(),
                    last_verified_at_ms: 0,
                    lease_expires_at_ms: 0,
                    stale_allow_active: false,
                    stale_grace_expires_at_ms: None,
                    retry_after_until_ms: None,
                    retry_after_seconds: None,
                    outage_message: None,
                    refresh_holder_id: None,
                    refresh_slot_expires_at_ms: None,
                    updated_at_ms: now_ms,
                });
            next.group_did = group_did.to_owned();
            next.refresh_holder_id = Some(decision.holder_id.clone());
            next.refresh_slot_expires_at_ms = Some(decision.slot_expires_at_ms);
            next.updated_at_ms = now_ms;
            self.upsert_channel_delegation_lease(&next)?;
        }
        Ok(decision)
    }

    /// Release a previously acquired delegation refresh slot if still held by `holder_id`.
    pub fn release_delegation_refresh_slot(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        holder_id: &str,
        now_ms: i64,
    ) -> Result<(), catbird_mls::MLSError> {
        let Some(mut row) = self.get_channel_delegation_lease(member_did, channel_space_uri)?
        else {
            return Ok(());
        };
        if row.refresh_holder_id.as_deref() == Some(holder_id) {
            row.refresh_holder_id = None;
            row.refresh_slot_expires_at_ms = None;
            row.updated_at_ms = now_ms;
            self.upsert_channel_delegation_lease(&row)?;
        }
        Ok(())
    }

    /// Record a freshly verified OD-1C delegation lease (`~4.5m` proactive hint), clearing any
    /// stale-allow outage banner, `429 Retry-After` backoff, and active refresh slot.
    pub fn record_delegation_lease(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        group_did: &str,
        now_ms: i64,
        lease_ttl_ms: Option<i64>,
    ) -> Result<catbird_mls::workspaces::ChannelDelegationLeaseRecord, catbird_mls::MLSError> {
        let ttl = lease_ttl_ms
            .unwrap_or(catbird_mls::workspaces::OD1C_PROACTIVE_LEASE_TTL_MS)
            .max(1_000);
        let row = catbird_mls::workspaces::ChannelDelegationLeaseRecord {
            member_did: member_did.to_owned(),
            channel_space_uri: channel_space_uri.to_owned(),
            group_did: group_did.to_owned(),
            last_verified_at_ms: now_ms,
            lease_expires_at_ms: now_ms.saturating_add(ttl),
            stale_allow_active: false,
            stale_grace_expires_at_ms: None,
            retry_after_until_ms: None,
            retry_after_seconds: None,
            outage_message: None,
            refresh_holder_id: None,
            refresh_slot_expires_at_ms: None,
            updated_at_ms: now_ms,
        };
        self.upsert_channel_delegation_lease(&row)?;
        Ok(row)
    }

    /// Record a Policy B stale-allow outage response on `sendMessage` without extending the
    /// positive proactive lease.
    pub fn record_channel_auth_stale_allow(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        group_did: &str,
        now_ms: i64,
        message: Option<&str>,
    ) -> Result<catbird_mls::workspaces::ChannelDelegationLeaseRecord, catbird_mls::MLSError> {
        let existing = self.get_channel_delegation_lease(member_did, channel_space_uri)?;
        let last_verified = existing
            .as_ref()
            .map(|r| r.last_verified_at_ms)
            .unwrap_or(0);
        let grace_expires_at = existing
            .as_ref()
            .filter(|r| r.stale_allow_active)
            .and_then(|r| r.stale_grace_expires_at_ms)
            .unwrap_or_else(|| {
                catbird_mls::workspaces::compute_stale_grace_expires_at(last_verified, now_ms)
            });
        let row = catbird_mls::workspaces::ChannelDelegationLeaseRecord {
            member_did: member_did.to_owned(),
            channel_space_uri: channel_space_uri.to_owned(),
            group_did: group_did.to_owned(),
            last_verified_at_ms: last_verified,
            lease_expires_at_ms: existing
                .as_ref()
                .map(|r| r.lease_expires_at_ms)
                .unwrap_or(0),
            stale_allow_active: true,
            stale_grace_expires_at_ms: Some(grace_expires_at),
            retry_after_until_ms: None,
            retry_after_seconds: None,
            outage_message: Some(
                message
                    .unwrap_or(catbird_mls::workspaces::CHANNEL_AUTH_OUTAGE_BANNER_DEFAULT_MESSAGE)
                    .to_owned(),
            ),
            refresh_holder_id: None,
            refresh_slot_expires_at_ms: None,
            updated_at_ms: now_ms,
        };
        self.upsert_channel_delegation_lease(&row)?;
        Ok(row)
    }

    /// Clear an active stale-allow outage banner after a healthy non-stale-allow response.
    pub fn clear_channel_auth_outage_if_active(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        now_ms: i64,
    ) -> Result<(), catbird_mls::MLSError> {
        let Some(mut row) = self.get_channel_delegation_lease(member_did, channel_space_uri)?
        else {
            return Ok(());
        };
        if row.stale_allow_active
            || row.stale_grace_expires_at_ms.is_some()
            || row.retry_after_until_ms.is_some()
        {
            row.stale_allow_active = false;
            row.stale_grace_expires_at_ms = None;
            row.retry_after_until_ms = None;
            row.retry_after_seconds = None;
            row.outage_message = None;
            row.updated_at_ms = now_ms;
            self.upsert_channel_delegation_lease(&row)?;
        }
        Ok(())
    }

    /// Record a `429 RateLimitExceeded` / `RateLimited` backoff respecting `Retry-After`
    /// (NEVER activates stale-allow!).
    pub fn record_channel_auth_rate_limited(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        group_did: &str,
        now_ms: i64,
        retry_after_secs: u64,
    ) -> Result<catbird_mls::workspaces::ChannelDelegationLeaseRecord, catbird_mls::MLSError> {
        let clamped_secs = retry_after_secs.max(1);
        let existing = self.get_channel_delegation_lease(member_did, channel_space_uri)?;
        let row = catbird_mls::workspaces::ChannelDelegationLeaseRecord {
            member_did: member_did.to_owned(),
            channel_space_uri: channel_space_uri.to_owned(),
            group_did: group_did.to_owned(),
            last_verified_at_ms: existing
                .as_ref()
                .map(|r| r.last_verified_at_ms)
                .unwrap_or(0),
            lease_expires_at_ms: 0,
            stale_allow_active: false,
            stale_grace_expires_at_ms: None,
            retry_after_until_ms: Some(
                now_ms.saturating_add((clamped_secs as i64).saturating_mul(1_000)),
            ),
            retry_after_seconds: Some(clamped_secs),
            outage_message: None,
            refresh_holder_id: None,
            refresh_slot_expires_at_ms: None,
            updated_at_ms: now_ms,
        };
        self.upsert_channel_delegation_lease(&row)?;
        Ok(row)
    }

    /// Invalidate a local proactive lease on `ChannelAuthorizationRequired`,
    /// `ChannelAccessDenied`, or `DelegationTokenRejected`.
    pub fn invalidate_channel_delegation_lease(
        &self,
        member_did: &str,
        channel_space_uri: &str,
        group_did: &str,
        now_ms: i64,
    ) -> Result<(), catbird_mls::MLSError> {
        let existing = self.get_channel_delegation_lease(member_did, channel_space_uri)?;
        let mut row =
            existing.unwrap_or_else(|| catbird_mls::workspaces::ChannelDelegationLeaseRecord {
                member_did: member_did.to_owned(),
                channel_space_uri: channel_space_uri.to_owned(),
                group_did: group_did.to_owned(),
                last_verified_at_ms: 0,
                lease_expires_at_ms: 0,
                stale_allow_active: false,
                stale_grace_expires_at_ms: None,
                retry_after_until_ms: None,
                retry_after_seconds: None,
                outage_message: None,
                refresh_holder_id: None,
                refresh_slot_expires_at_ms: None,
                updated_at_ms: now_ms,
            });
        row.group_did = group_did.to_owned();
        row.lease_expires_at_ms = 0;
        row.stale_allow_active = false;
        row.stale_grace_expires_at_ms = None;
        row.outage_message = None;
        row.updated_at_ms = now_ms;
        self.upsert_channel_delegation_lease(&row)
    }

    /// Unlink a closed database path (and any `-journal`, `-wal`, `-shm` sidecars) from the
    /// encrypted OPFS SAH pool VFS.
    pub fn delete_opfs_database(db_path: &str) -> Result<(), WasmSqliteError> {
        if OPEN_DATABASES.with(|paths| paths.borrow().contains(db_path)) {
            return Err(WasmSqliteError::opfs_lock_contention(
                SQLITE_BUSY,
                "Cannot delete an open OPFS database",
            ));
        }
        // SAFETY: `ENCRYPTED_OPFS_VFS_NAME` is a static NUL-terminated CStr.
        let vfs = unsafe { sqlite3_vfs_find(ENCRYPTED_OPFS_VFS_NAME.as_ptr()) };
        if vfs.is_null() {
            return Ok(());
        }
        for candidate in [
            db_path.to_owned(),
            format!("{db_path}-journal"),
            format!("{db_path}-wal"),
            format!("{db_path}-shm"),
        ] {
            let c_path = CString::new(candidate.as_str())
                .map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
            // SAFETY: `vfs` is a registered `'static` `sqlite3_vfs` descriptor and `c_path` is a
            // valid NUL-terminated C string not currently open in `OPEN_DATABASES`.
            let rc = unsafe {
                match (*vfs).xDelete {
                    Some(del) => del(vfs, c_path.as_ptr(), 1),
                    None => SQLITE_OK,
                }
            };
            if rc != SQLITE_OK && rc != SQLITE_IOERR_DELETE_NOENT {
                return Err(WasmSqliteError::sqlite(
                    rc,
                    format!("Failed to delete OPFS database path {candidate}"),
                ));
            }
        }
        Ok(())
    }

    /// Distinct conversation IDs currently holding rows in `labyrinth_queue`.
    pub fn list_labyrinth_queue_conversations(&self) -> Result<Vec<String>, catbird_mls::MLSError> {
        let rows = self
            .query_text(
                "SELECT DISTINCT conversation_id FROM labyrinth_queue ORDER BY conversation_id ASC",
                &[],
                1,
            )
            .map_err(map_wasm_mls_err)?;
        Ok(rows
            .into_iter()
            .filter_map(|mut r| r.pop().flatten())
            .filter(|cid| !cid.is_empty())
            .collect())
    }

    /// Total `(item_count, total_payload_bytes)` stored in `labyrinth_queue`.
    pub fn labyrinth_queue_usage(&self) -> Result<(usize, usize), catbird_mls::MLSError> {
        let usage = self
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(payload_bytes)), 0) FROM labyrinth_queue",
                &[],
                &[],
                |row| {
                    Ok((
                        usize::try_from(row.i64(0)).unwrap_or(0),
                        usize::try_from(row.i64(1)).unwrap_or(0),
                    ))
                },
            )
            .map_err(map_wasm_mls_err)?;
        Ok(usage.unwrap_or((0, 0)))
    }

    /// Minimum sequenced `seq >= 1` among unflushed `labyrinth_queue` rows for `conversation_id`.
    pub fn min_labyrinth_queue_seq(
        &self,
        conversation_id: &str,
    ) -> Result<Option<i64>, catbird_mls::MLSError> {
        let seq = self
            .query_row(
                "SELECT MIN(CASE \
                     WHEN seq >= 1 THEN seq \
                     WHEN json_valid(CAST(payload_bytes AS TEXT)) \
                          AND json_extract(CAST(payload_bytes AS TEXT), '$.conversation_id') = ?1 \
                          AND CAST(json_extract(CAST(payload_bytes AS TEXT), '$.seq') AS INTEGER) >= 1 \
                     THEN CAST(json_extract(CAST(payload_bytes AS TEXT), '$.seq') AS INTEGER) \
                     ELSE 1 \
                 END) \
                 FROM labyrinth_queue \
                 WHERE conversation_id = ?1",
                &[(1, conversation_id)],
                &[],
                |row| row.i64_strict_opt(0),
            )
            .map_err(map_wasm_mls_err)?
            .flatten();
        Ok(seq.filter(|s| *s >= 1))
    }

    /// List `(op_key, payload_json)` rows from `pending_ops` matching `op_kind`.
    pub fn list_pending_ops_by_kind(
        &self,
        op_kind: &str,
    ) -> Result<Vec<(String, String)>, catbird_mls::MLSError> {
        self.query_map(
            "SELECT op_key, payload_json FROM pending_ops WHERE op_kind = ?1 ORDER BY op_key ASC",
            &[(1, op_kind)],
            &[],
            |row| Ok((row.text(0), row.text(1))),
        )
        .map_err(map_wasm_mls_err)
    }

    /// Extract the last error message and extended result code from the database handle.
    pub fn last_error(&self, code: i32) -> WasmSqliteError {
        // SAFETY: `self.db` is a valid open `sqlite3*` handle in this single-threaded Worker;
        // `sqlite3_extended_errcode` reads the handle's integer extended code, and `sqlite3_errmsg`
        // returns either null or a NUL-terminated string valid until the next SQLite API call on
        // `self.db`, which we copy into an owned `String` immediately.
        let (effective_code, msg) = unsafe {
            let ext = sqlite3_extended_errcode(self.db);
            let resolved_code = if ext != 0 && (ext & 0xff) == (code & 0xff) {
                ext
            } else {
                code
            };
            let ptr = sqlite3_errmsg(self.db);
            let msg = if ptr.is_null() {
                "unknown error".to_string()
            } else {
                let c_str = std::ffi::CStr::from_ptr(ptr.cast());
                c_str.to_string_lossy().into_owned()
            };
            (resolved_code, msg)
        };
        WasmSqliteError::sqlite(effective_code, msg)
    }

    pub fn delete_message(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_params(
            "DELETE FROM messages WHERE conversation_id = ?1 AND message_id = ?2",
            &[(1, conversation_id), (2, message_id)],
        )
        .map_err(map_wasm_mls_err)
    }
}

impl Drop for SqliteConn {
    fn drop(&mut self) {
        // Finalize every cached `sqlite3_stmt*` BEFORE closing `self.db`, otherwise
        // `sqlite3_close` returns `SQLITE_BUSY` and leaves `db_path` stuck in `OPEN_DATABASES`.
        for (_, stmt) in self.stmt_cache.get_mut().drain() {
            if !stmt.is_null() {
                // SAFETY: Every pointer in `stmt_cache` was created by `sqlite3_prepare_v2`
                // on `self.db`, is uniquely owned by `self.stmt_cache` (all `PreparedStmt`
                // borrows ended before `Drop::drop`), and is finalized exactly once here.
                unsafe {
                    sqlite3_finalize(stmt);
                }
            }
        }
        if !self.db.is_null() {
            // SAFETY: `self.db` was opened by `sqlite3_open_v2`, is uniquely owned by `self`,
            // and all cached and uncached statements on `self.db` have been finalized above.
            unsafe {
                if sqlite3_close(self.db) == SQLITE_OK {
                    self.db = std::ptr::null_mut();
                    OPEN_DATABASES.with(|paths| {
                        paths.borrow_mut().remove(&self.db_path);
                    });
                }
            }
        }
    }
}

fn map_wasm_kv_err(err: WasmSqliteError) -> catbird_mls::storage::openmls_kv::OpenMlsKvError {
    catbird_mls::storage::openmls_kv::OpenMlsKvError::Sql(err.to_string())
}

fn map_wasm_mls_err(err: WasmSqliteError) -> catbird_mls::MLSError {
    catbird_mls::MLSError::Internal(err.to_string())
}

/// A `messages` row selected as `message_id, conversation_id, group_id (blob), epoch, seq,
/// sender_did, sender_device_id, plaintext_json, created_at_ms, is_own`.
fn decode_message_row(row: &SqliteRow<'_>) -> catbird_mls::storage::MessageRow {
    catbird_mls::storage::MessageRow {
        message_id: row.text(0),
        conversation_id: row.text(1),
        group_id: row.blob(2),
        epoch: row.i64(3),
        seq: row.i64(4),
        sender_did: row.text(5),
        sender_device_id: row.text(6),
        plaintext_json: row.text(7),
        created_at_ms: row.i64(8),
        is_own: row.bool(9),
    }
}

fn decode_conversation_row(row: &SqliteRow<'_>) -> catbird_mls::storage::ConversationRow {
    catbird_mls::storage::ConversationRow {
        conversation_id: row.text(0),
        group_id: row.blob(1),
        generation: row.i64(2),
        epoch: row.i64(3),
        last_seq: row.i64(4),
        sequencer_did: row.text(5),
        space_uri: row.text_opt(6),
        title: row.text_opt(7),
        unread_count: row.i64(8),
        updated_at_ms: row.i64(9),
    }
}

fn decode_request_row(row: &SqliteRow<'_>) -> catbird_mls::storage::RequestRow {
    catbird_mls::storage::RequestRow {
        request_id: row.text(0),
        conversation_id: row.text(1),
        sender_did: row.text(2),
        recipient_did: row.text(3),
        consent: row.text(4),
        first_message_id: row.text_opt(5),
        first_message_archived: row.bool(6),
        payload_json: row.text(7),
        expires_at_ms: row.i64(8),
        updated_at_ms: row.i64(9),
    }
}

fn decode_group_metadata_row(row: &SqliteRow<'_>) -> catbird_mls::storage::GroupMetadataRow {
    catbird_mls::storage::GroupMetadataRow {
        conversation_id: row.text(0),
        metadata_version: row.i64(1),
        epoch: row.i64(2),
        title: row.text_opt(3),
        description: row.text_opt(4),
        avatar_setter_did: row.text_opt(5),
        avatar_blob_cid: row.text_opt(6),
        avatar_sym_key: row.blob_opt(7).filter(|b| !b.is_empty()),
        avatar_sha256: row.blob_opt(8).filter(|b| !b.is_empty()),
        avatar_mime_type: row.text_opt(9),
        metadata_json: row.text(10),
        updated_at_ms: row.i64(11),
    }
}

fn decode_mutation_journal_row(row: &SqliteRow<'_>) -> catbird_mls::storage::MutationJournalRow {
    catbird_mls::storage::MutationJournalRow {
        journal_id: row.text(0),
        op_type: row.text(1),
        epoch_seq: u64::try_from(row.i64(2)).unwrap_or(0),
        state_json: row.text(3),
        status: row.text(4),
        created_at_ms: row.i64(5),
        updated_at_ms: row.i64(6),
    }
}

fn decode_routing_cache_row(row: &SqliteRow<'_>) -> catbird_mls::storage::RoutingCacheRow {
    catbird_mls::storage::RoutingCacheRow {
        did: row.text(0),
        home_ds_did: row.text(1),
        home_ds_endpoint: row.text_opt(2),
        pds_endpoint: row.text_opt(3),
        resolved_at_ms: row.i64(4),
    }
}

fn decode_labyrinth_queue_row(row: &SqliteRow<'_>) -> catbird_mls::storage::LabyrinthQueueRow {
    catbird_mls::storage::LabyrinthQueueRow {
        item_id: row.text(0),
        conversation_id: row.text(1),
        group_id_hex: row.text(2),
        seq: row.i64(3),
        payload_bytes: row.blob(4),
        created_at_ms: row.i64(5),
    }
}

fn decode_channel_delegation_lease_row(
    row: &SqliteRow<'_>,
) -> Result<catbird_mls::workspaces::ChannelDelegationLeaseRecord, WasmSqliteError> {
    Ok(catbird_mls::workspaces::ChannelDelegationLeaseRecord {
        member_did: row.text(0),
        channel_space_uri: row.text(1),
        group_did: row.text(2),
        last_verified_at_ms: row.i64(3),
        lease_expires_at_ms: row.i64(4),
        stale_allow_active: row.bool(5),
        stale_grace_expires_at_ms: row.i64_strict_opt(6)?,
        retry_after_until_ms: row.i64_strict_opt(7)?,
        retry_after_seconds: row.i64_strict_opt(8)?.and_then(|v| u64::try_from(v).ok()),
        outage_message: row.text_opt(9),
        refresh_holder_id: row.text_opt(10),
        refresh_slot_expires_at_ms: row.i64_strict_opt(11)?,
        updated_at_ms: row.i64(12),
    })
}

impl catbird_mls::storage::openmls_kv::KvBackend for SqliteConn {
    fn kv_get(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, catbird_mls::storage::openmls_kv::OpenMlsKvError> {
        self.kv_get_scoped(version, scope, key)
            .map_err(map_wasm_kv_err)
    }

    fn kv_put(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), catbird_mls::storage::openmls_kv::OpenMlsKvError> {
        self.kv_put_scoped(version, scope, key, value)
            .map_err(map_wasm_kv_err)
    }

    fn kv_delete(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<(), catbird_mls::storage::openmls_kv::OpenMlsKvError> {
        self.kv_delete_scoped(version, scope, key)
            .map_err(map_wasm_kv_err)
    }

    fn kv_list_keys_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, catbird_mls::storage::openmls_kv::OpenMlsKvError> {
        self.kv_list_keys_scoped(version, scope)
            .map_err(map_wasm_kv_err)
    }

    fn kv_list_entries_in_scope(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, catbird_mls::storage::openmls_kv::OpenMlsKvError> {
        self.kv_list_entries_scoped(version, scope)
            .map_err(map_wasm_kv_err)
    }

    fn kv_count_all(&self) -> Result<usize, catbird_mls::storage::openmls_kv::OpenMlsKvError> {
        self.kv_count_all_rows().map_err(map_wasm_kv_err)
    }
}

impl catbird_mls::storage::driver_wasm::WasmSqlBackend for SqliteConn {
    fn begin_immediate(&self) -> Result<(), catbird_mls::MLSError> {
        self.exec_raw("BEGIN IMMEDIATE").map_err(map_wasm_mls_err)
    }

    fn commit_tx(&self) -> Result<(), catbird_mls::MLSError> {
        self.exec_raw("COMMIT").map_err(map_wasm_mls_err)
    }

    fn rollback_tx(&self) -> Result<(), catbird_mls::MLSError> {
        self.exec_raw("ROLLBACK").map_err(map_wasm_mls_err)
    }

    fn get_account_meta(&self, key: &str) -> Result<Option<String>, catbird_mls::MLSError> {
        self.query_row(
            "SELECT value_json FROM account_meta WHERE key = ?1 LIMIT 1",
            &[(1, key)],
            &[],
            |row| Ok(row.text_opt(0)),
        )
        .map(Option::flatten)
        .map_err(map_wasm_mls_err)
    }

    fn put_account_meta(
        &self,
        key: &str,
        value_json: &str,
        updated_at_ms: i64,
    ) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_mixed_params(
            "INSERT OR REPLACE INTO account_meta (key, value_json, updated_at_ms) VALUES (?1, ?2, ?3)",
            &[(1, key), (2, value_json)],
            &[(3, updated_at_ms)],
        )
        .map_err(map_wasm_mls_err)
    }

    fn delete_account_meta(&self, key: &str) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_params("DELETE FROM account_meta WHERE key = ?1", &[(1, key)])
            .map_err(map_wasm_mls_err)
    }

    fn upsert_conversation(
        &self,
        row: &catbird_mls::storage::ConversationRow,
    ) -> Result<(), catbird_mls::MLSError> {
        let space_uri = row.space_uri.as_deref().unwrap_or("");
        let title = row.title.as_deref().unwrap_or("");
        self.exec_with_text_int_blob_params(
            "INSERT INTO conversations (conversation_id, group_id, generation, epoch, last_seq, sequencer_did, space_uri, title, unread_count, updated_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULLIF(?7, ''), NULLIF(?8, ''), ?9, ?10) \
             ON CONFLICT(conversation_id) DO UPDATE SET \
                group_id = excluded.group_id, generation = excluded.generation, epoch = excluded.epoch, \
                last_seq = MAX(conversations.last_seq, excluded.last_seq), sequencer_did = excluded.sequencer_did, \
                space_uri = excluded.space_uri, title = excluded.title, \
                unread_count = excluded.unread_count, updated_at_ms = excluded.updated_at_ms",
            &[
                (1, &row.conversation_id),
                (6, &row.sequencer_did),
                (7, space_uri),
                (8, title),
            ],
            &[
                (3, row.generation),
                (4, row.epoch),
                (5, row.last_seq),
                (9, row.unread_count),
                (10, row.updated_at_ms),
            ],
            &[(2, &row.group_id)],
        )
        .map_err(map_wasm_mls_err)
    }

    fn get_conversation(
        &self,
        conversation_id: &str,
    ) -> Result<Option<catbird_mls::storage::ConversationRow>, catbird_mls::MLSError> {
        self.query_row(
            "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, space_uri, title, unread_count, updated_at_ms \
             FROM conversations WHERE conversation_id = ?1 LIMIT 1",
            &[(1, conversation_id)],
            &[],
            |row| Ok(decode_conversation_row(row)),
        )
        .map_err(map_wasm_mls_err)
    }

    fn list_conversations(
        &self,
        before_updated_ms: Option<i64>,
        limit: usize,
    ) -> Result<Vec<catbird_mls::storage::ConversationRow>, catbird_mls::MLSError> {
        let bound = before_updated_ms.unwrap_or(i64::MAX);
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.query_map(
            "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, space_uri, title, unread_count, updated_at_ms \
             FROM conversations WHERE updated_at_ms < ?1 ORDER BY updated_at_ms DESC, conversation_id ASC LIMIT ?2",
            &[],
            &[(1, bound), (2, sql_limit)],
            |row| Ok(decode_conversation_row(row)),
        )
        .map_err(map_wasm_mls_err)
    }

    fn delete_conversation(&self, conversation_id: &str) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_params(
            "DELETE FROM conversations WHERE conversation_id = ?1",
            &[(1, conversation_id)],
        )
        .map_err(map_wasm_mls_err)
    }

    fn insert_message(
        &self,
        row: &catbird_mls::storage::MessageRow,
    ) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_int_blob_params(
            "INSERT OR REPLACE INTO messages \
             (message_id, conversation_id, group_id, epoch, seq, sender_did, sender_device_id, plaintext_json, created_at_ms, is_own) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            &[
                (1, &row.message_id),
                (2, &row.conversation_id),
                (6, &row.sender_did),
                (7, &row.sender_device_id),
                (8, &row.plaintext_json),
            ],
            &[
                (4, row.epoch),
                (5, row.seq),
                (9, row.created_at_ms),
                (10, i64::from(row.is_own)),
            ],
            &[(3, &row.group_id)],
        )
        .map_err(map_wasm_mls_err)
    }

    fn list_messages(
        &self,
        conversation_id: &str,
        before_seq: Option<i64>,
        limit: usize,
    ) -> Result<Vec<catbird_mls::storage::MessageRow>, catbird_mls::MLSError> {
        let bound = before_seq.unwrap_or(i64::MAX);
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.query_map(
            "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, sender_device_id, plaintext_json, created_at_ms, is_own \
             FROM messages WHERE conversation_id = ?1 AND seq < ?2 ORDER BY seq DESC LIMIT ?3",
            &[(1, conversation_id)],
            &[(2, bound), (3, sql_limit)],
            |row| Ok(decode_message_row(row)),
        )
        .map_err(map_wasm_mls_err)
    }

    fn purge_messages_from_sender(
        &self,
        conversation_id: Option<&str>,
        sender_did: &str,
    ) -> Result<usize, catbird_mls::MLSError> {
        if let Some(cid) = conversation_id {
            self.exec_with_text_params(
                "DELETE FROM messages WHERE conversation_id = ?1 AND sender_did = ?2",
                &[(1, cid), (2, sender_did)],
            )
            .map_err(map_wasm_mls_err)?;
        } else {
            self.exec_with_text_params(
                "DELETE FROM messages WHERE sender_did = ?1",
                &[(1, sender_did)],
            )
            .map_err(map_wasm_mls_err)?;
        }
        Ok(0)
    }

    fn upsert_request(
        &self,
        row: &catbird_mls::storage::RequestRow,
    ) -> Result<(), catbird_mls::MLSError> {
        let first_id = row.first_message_id.as_deref().unwrap_or("");
        self.exec_with_mixed_params(
            "INSERT OR REPLACE INTO requests \
             (request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, NULLIF(?6, ''), ?7, ?8, ?9, ?10)",
            &[
                (1, &row.request_id),
                (2, &row.conversation_id),
                (3, &row.sender_did),
                (4, &row.recipient_did),
                (5, &row.consent),
                (6, first_id),
                (8, &row.payload_json),
            ],
            &[
                (7, i64::from(row.first_message_archived)),
                (9, row.expires_at_ms),
                (10, row.updated_at_ms),
            ],
        )
        .map_err(map_wasm_mls_err)
    }

    fn get_request(
        &self,
        request_id: &str,
    ) -> Result<Option<catbird_mls::storage::RequestRow>, catbird_mls::MLSError> {
        self.query_row(
            "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
             FROM requests WHERE request_id = ?1 LIMIT 1",
            &[(1, request_id)],
            &[],
            |row| Ok(decode_request_row(row)),
        )
        .map_err(map_wasm_mls_err)
    }

    fn list_requests(
        &self,
        consent_filter: Option<&str>,
    ) -> Result<Vec<catbird_mls::storage::RequestRow>, catbird_mls::MLSError> {
        if let Some(filter) = consent_filter {
            match filter {
                "pending" => self.query_map(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent IN ('pending', 'incomingPending', 'outgoingPending', 'incoming_pending', 'outgoing_pending') ORDER BY updated_at_ms DESC, request_id ASC",
                    &[],
                    &[],
                    |row| Ok(decode_request_row(row)),
                ),
                "incomingPending" | "incoming_pending" => self.query_map(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent IN ('incomingPending', 'incoming_pending') ORDER BY updated_at_ms DESC, request_id ASC",
                    &[],
                    &[],
                    |row| Ok(decode_request_row(row)),
                ),
                "outgoingPending" | "outgoing_pending" => self.query_map(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent IN ('outgoingPending', 'outgoing_pending') ORDER BY updated_at_ms DESC, request_id ASC",
                    &[],
                    &[],
                    |row| Ok(decode_request_row(row)),
                ),
                "declined" | "closed" => self.query_map(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent IN ('declined', 'closed') ORDER BY updated_at_ms DESC, request_id ASC",
                    &[],
                    &[],
                    |row| Ok(decode_request_row(row)),
                ),
                _ => self.query_map(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent = ?1 ORDER BY updated_at_ms DESC, request_id ASC",
                    &[(1, filter)],
                    &[],
                    |row| Ok(decode_request_row(row)),
                ),
            }
        } else {
            self.query_map(
                "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                 FROM requests ORDER BY updated_at_ms DESC, request_id ASC",
                &[],
                &[],
                |row| Ok(decode_request_row(row)),
            )
        }
        .map_err(map_wasm_mls_err)
    }

    fn upsert_group_metadata(
        &self,
        row: &catbird_mls::storage::GroupMetadataRow,
    ) -> Result<(), catbird_mls::MLSError> {
        let title = row.title.as_deref().unwrap_or("");
        let desc = row.description.as_deref().unwrap_or("");
        let setter = row.avatar_setter_did.as_deref().unwrap_or("");
        let cid = row.avatar_blob_cid.as_deref().unwrap_or("");
        let mime = row.avatar_mime_type.as_deref().unwrap_or("");
        let sym = row.avatar_sym_key.as_deref().unwrap_or(&[]);
        let sha = row.avatar_sha256.as_deref().unwrap_or(&[]);
        self.exec_with_text_int_blob_params(
            "INSERT OR REPLACE INTO group_metadata_cache \
             (conversation_id, metadata_version, epoch, title, description, avatar_setter_did, avatar_blob_cid, avatar_sym_key, avatar_sha256, avatar_mime_type, metadata_json, updated_at_ms) \
             VALUES (?1, ?2, ?3, NULLIF(?4, ''), NULLIF(?5, ''), NULLIF(?6, ''), NULLIF(?7, ''), ?8, ?9, NULLIF(?10, ''), ?11, ?12)",
            &[
                (1, &row.conversation_id),
                (4, title),
                (5, desc),
                (6, setter),
                (7, cid),
                (10, mime),
                (11, &row.metadata_json),
            ],
            &[
                (2, row.metadata_version),
                (3, row.epoch),
                (12, row.updated_at_ms),
            ],
            &[(8, sym), (9, sha)],
        )
        .map_err(map_wasm_mls_err)
    }

    fn get_group_metadata(
        &self,
        conversation_id: &str,
    ) -> Result<Option<catbird_mls::storage::GroupMetadataRow>, catbird_mls::MLSError> {
        self.query_row(
            "SELECT conversation_id, metadata_version, epoch, title, description, avatar_setter_did, avatar_blob_cid, avatar_sym_key, avatar_sha256, avatar_mime_type, metadata_json, updated_at_ms \
             FROM group_metadata_cache WHERE conversation_id = ?1 LIMIT 1",
            &[(1, conversation_id)],
            &[],
            |row| Ok(decode_group_metadata_row(row)),
        )
        .map_err(map_wasm_mls_err)
    }

    fn upsert_mutation_journal(
        &self,
        row: &catbird_mls::storage::MutationJournalRow,
    ) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_mixed_params(
            "INSERT OR REPLACE INTO mutation_journal \
             (journal_id, op_type, epoch_seq, state_json, status, created_at_ms, updated_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            &[
                (1, &row.journal_id),
                (2, &row.op_type),
                (4, &row.state_json),
                (5, &row.status),
            ],
            &[
                (3, row.epoch_seq as i64),
                (6, row.created_at_ms),
                (7, row.updated_at_ms),
            ],
        )
        .map_err(map_wasm_mls_err)
    }

    fn list_mutation_journal_pending(
        &self,
    ) -> Result<Vec<catbird_mls::storage::MutationJournalRow>, catbird_mls::MLSError> {
        self.query_map(
            "SELECT journal_id, op_type, epoch_seq, state_json, status, created_at_ms, updated_at_ms \
             FROM mutation_journal WHERE status != 'done' ORDER BY created_at_ms ASC",
            &[],
            &[],
            |row| Ok(decode_mutation_journal_row(row)),
        )
        .map_err(map_wasm_mls_err)
    }

    fn delete_mutation_journal(&self, journal_id: &str) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_params(
            "DELETE FROM mutation_journal WHERE journal_id = ?1",
            &[(1, journal_id)],
        )
        .map_err(map_wasm_mls_err)
    }

    fn upsert_routing_cache(
        &self,
        row: &catbird_mls::storage::RoutingCacheRow,
    ) -> Result<(), catbird_mls::MLSError> {
        let ds_ep = row.home_ds_endpoint.as_deref().unwrap_or("");
        let pds_ep = row.pds_endpoint.as_deref().unwrap_or("");
        self.exec_with_mixed_params(
            "INSERT OR REPLACE INTO routing_cache \
             (did, home_ds_did, home_ds_endpoint, pds_endpoint, resolved_at_ms) \
             VALUES (?1, ?2, NULLIF(?3, ''), NULLIF(?4, ''), ?5)",
            &[
                (1, &row.did),
                (2, &row.home_ds_did),
                (3, ds_ep),
                (4, pds_ep),
            ],
            &[(5, row.resolved_at_ms)],
        )
        .map_err(map_wasm_mls_err)
    }

    fn get_routing_cache(
        &self,
        did: &str,
    ) -> Result<Option<catbird_mls::storage::RoutingCacheRow>, catbird_mls::MLSError> {
        self.query_row(
            "SELECT did, home_ds_did, home_ds_endpoint, pds_endpoint, resolved_at_ms \
             FROM routing_cache WHERE did = ?1 LIMIT 1",
            &[(1, did)],
            &[],
            |row| Ok(decode_routing_cache_row(row)),
        )
        .map_err(map_wasm_mls_err)
    }

    fn put_labyrinth_state(
        &self,
        state_key: &str,
        value_bytes: &[u8],
        updated_at_ms: i64,
    ) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_int_blob_params(
            "INSERT OR REPLACE INTO labyrinth_state (state_key, value_bytes, updated_at_ms) VALUES (?1, ?2, ?3)",
            &[(1, state_key)],
            &[(3, updated_at_ms)],
            &[(2, value_bytes)],
        )
        .map_err(map_wasm_mls_err)
    }

    fn get_labyrinth_state(
        &self,
        state_key: &str,
    ) -> Result<Option<Vec<u8>>, catbird_mls::MLSError> {
        self.query_blob(
            "SELECT value_bytes FROM labyrinth_state WHERE state_key = ?1 LIMIT 1",
            &[(1, state_key)],
        )
        .map_err(map_wasm_mls_err)
    }

    fn enqueue_labyrinth_item(
        &self,
        row: &catbird_mls::storage::LabyrinthQueueRow,
    ) -> Result<(), catbird_mls::MLSError> {
        let clamped_seq = row.seq.max(0);
        self.exec_with_text_int_blob_params(
            "INSERT OR REPLACE INTO labyrinth_queue \
             (item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                (1, &row.item_id),
                (2, &row.conversation_id),
                (3, &row.group_id_hex),
            ],
            &[(4, clamped_seq), (6, row.created_at_ms)],
            &[(5, &row.payload_bytes)],
        )
        .map_err(map_wasm_mls_err)
    }

    fn list_labyrinth_queue(
        &self,
        conversation_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<catbird_mls::storage::LabyrinthQueueRow>, catbird_mls::MLSError> {
        let sql_limit = i64::try_from(limit).unwrap_or(i64::MAX);
        if let Some(cid) = conversation_id {
            self.query_map(
                "SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms \
                 FROM labyrinth_queue WHERE conversation_id = ?1 \
                 ORDER BY seq ASC, created_at_ms ASC, item_id ASC LIMIT ?2",
                &[(1, cid)],
                &[(2, sql_limit)],
                |row| Ok(decode_labyrinth_queue_row(row)),
            )
        } else {
            self.query_map(
                "SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms \
                 FROM labyrinth_queue \
                 ORDER BY seq ASC, created_at_ms ASC, item_id ASC LIMIT ?1",
                &[],
                &[(1, sql_limit)],
                |row| Ok(decode_labyrinth_queue_row(row)),
            )
        }
        .map_err(map_wasm_mls_err)
    }

    fn dequeue_labyrinth_item(&self, item_id: &str) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_params(
            "DELETE FROM labyrinth_queue WHERE item_id = ?1",
            &[(1, item_id)],
        )
        .map_err(map_wasm_mls_err)
    }
}

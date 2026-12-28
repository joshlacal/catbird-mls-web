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
    Sqlite { code: i32, message: String },

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Null pointer from SQLite")]
    NullPointer,

    #[error("{0}")]
    UnsupportedDataGeneration(#[from] crate::protocol::UnsupportedDataGenerationError),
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
    i32::try_from(len).map_err(|_| WasmSqliteError::Sqlite {
        code: SQLITE_TOOBIG,
        message: format!("parameter length {len} exceeds i32::MAX"),
    })
}

#[inline]
fn sqlite_col_idx(idx: usize) -> Result<i32, WasmSqliteError> {
    i32::try_from(idx).map_err(|_| WasmSqliteError::Sqlite {
        code: SQLITE_RANGE,
        message: format!("column index {idx} exceeds i32::MAX"),
    })
}

#[inline]
fn sqlite_nonneg_usize(raw: i32) -> usize {
    usize::try_from(raw).unwrap_or(0)
}

/// RAII guard finalizing a prepared `sqlite3_stmt*` on every normal or early-error exit path.
struct PreparedStmt(*mut sqlite3_stmt);

impl Drop for PreparedStmt {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was produced by a successful `sqlite3_prepare_v2` call, is owned
            // exclusively by this `PreparedStmt`, and is finalized at most once on drop.
            unsafe {
                sqlite3_finalize(self.0);
            }
        }
    }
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
    let unavailable = |detail: &str| WasmSqliteError::Sqlite {
        code: SQLITE_CANTOPEN,
        message: format!("Protected storage owner lock unavailable: {detail}"),
    };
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
        return Err(WasmSqliteError::Sqlite {
            code: SQLITE_BUSY,
            message: "Protected OPFS storage lock is held by another Worker".into(),
        });
    }
    let still_held = OPFS_OWNER_RELEASE.with(|cell| cell.borrow().is_some());
    if !still_held {
        if let Some(promise) = req_promise {
            let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
        }
        return Err(WasmSqliteError::Sqlite {
            code: SQLITE_BUSY,
            message: "Protected OPFS storage lock was released during acquisition".into(),
        });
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

/// Test-only fault-injection hook for `SqliteConn::initialize_opfs`.
/// Accepts `"install"` or `"ensure_capacity"` to inject a one-shot failure and
/// verify that the OPFS Web Lock and `OPFS_OWNER` flag are released on error.
#[doc(hidden)]
pub fn arm_opfs_init_failure_for_test(stage: &str) {
    let code = match stage {
        "install" => OPFS_INIT_FAULT_INSTALL,
        "ensure_capacity" => OPFS_INIT_FAULT_ENSURE_CAPACITY,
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
                return Err(WasmSqliteError::Sqlite {
                    code: SQLITE_CANTOPEN,
                    message: "OPFS initialization failed: injected sahpool::install failure".into(),
                });
            }
            let pool = sqlite_wasm_vfs::sahpool::install::<WasmOsCallback>(
                &sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfg::default(),
                false,
            )
            .await
            .map_err(|error| WasmSqliteError::Sqlite {
                code: SQLITE_CANTOPEN,
                message: format!("OPFS initialization failed: {error}"),
            })?;
            if OPFS_POOL_PAUSED.with(std::cell::Cell::get) {
                pool.resume()
                    .await
                    .map_err(|error| WasmSqliteError::Sqlite {
                        code: SQLITE_CANTOPEN,
                        message: format!("OPFS pool resume failed: {error}"),
                    })?;
                OPFS_POOL_PAUSED.with(|paused| paused.set(false));
            }
            if OPFS_INIT_FAULT.with(std::cell::Cell::get) == OPFS_INIT_FAULT_ENSURE_CAPACITY {
                OPFS_INIT_FAULT.with(|fault| fault.set(OPFS_INIT_FAULT_NONE));
                let _ = pool.pause();
                OPFS_POOL_PAUSED.with(|paused| paused.set(true));
                return Err(WasmSqliteError::Sqlite {
                    code: SQLITE_CANTOPEN,
                    message:
                        "Protected OPFS capacity unavailable: injected ensure_capacity failure"
                            .into(),
                });
            }
            // DELETE releases the journal entry after each transaction, so the
            // original 128 slots still hold 128 persistent account databases.
            // ensure_capacity grows existing smaller pools in place.
            if let Err(error) = pool.ensure_capacity(128).await {
                let _ = pool.pause();
                OPFS_POOL_PAUSED.with(|paused| paused.set(true));
                return Err(WasmSqliteError::Sqlite {
                    code: SQLITE_CANTOPEN,
                    message: format!("Protected OPFS capacity unavailable: {error}"),
                });
            }
            OPFS_POOL_PAUSE.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    let _ = pool.pause();
                }));
            });
            // SAFETY: `sahpool::install` completed above in this dedicated single-threaded Worker.
            let shim_rc = unsafe { opfs_sector512_vfs::ensure_registered() };
            if shim_rc != SQLITE_OK {
                return Err(WasmSqliteError::Sqlite {
                    code: shim_rc,
                    message: "cannot register 512-sector OPFS VFS adapter".into(),
                });
            }
            // sqlite3mc encryption requires its wrapper around the persistent VFS,
            // not an open directly against the underlying OPFS implementation.
            // SAFETY: Both VFS names are static NUL-terminated CStrs, and `OPFS_SECTOR512_VFS_NAME`
            // was registered with `SQLITE_OK` above.
            if unsafe { sqlite3_vfs_find(ENCRYPTED_OPFS_VFS_NAME.as_ptr()) }.is_null() {
                let result = unsafe { sqlite3mc_vfs_create(OPFS_SECTOR512_VFS_NAME.as_ptr(), 0) };
                if result != SQLITE_OK {
                    return Err(WasmSqliteError::Sqlite {
                        code: result,
                        message: "cannot register encrypted OPFS VFS".into(),
                    });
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
            return Err(WasmSqliteError::Sqlite {
                code: SQLITE_BUSY,
                message: "Cannot release OPFS owner lock while databases are still open".into(),
            });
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
            return Err(WasmSqliteError::Sqlite {
                code: SQLITE_BUSY,
                message: "Protected database already has a live owner in this Worker".into(),
            });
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
            if !db.is_null() {
                // SAFETY: SQLite may allocate an error handle on failed `sqlite3_open_v2`; closing
                // non-null `db` immediately prevents leaking that handle.
                unsafe {
                    sqlite3_close(db);
                }
            }
            return Err(WasmSqliteError::Sqlite {
                code: ret,
                message: "Failed to open database".to_string(),
            });
        }

        OPEN_DATABASES.with(|paths| {
            paths.borrow_mut().insert(db_path.to_owned());
        });
        let conn = Self {
            db,
            db_path: db_path.to_owned(),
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
        // Force key validation now, before callers can reserve remote work.
        conn.exec_raw("SELECT count(*) FROM sqlite_master;")?;
        // Ensure the unified 15-table schema (`Spec §6.1`) and enforce the
        // `LOCAL_STATE_FORMAT_VERSION` + `CHAT_DATA_GENERATION` cutover gate.
        conn.enforce_local_state_generation_on_open()?;
        conn.rewrite_legacy_space_uris_on_open()?;

        Ok(conn)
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
        let rows = self.query_text(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            &[],
            1,
        )?;
        let count = rows
            .first()
            .and_then(|row| row.first())
            .and_then(|cell| cell.as_deref())
            .and_then(|raw| raw.parse::<usize>().ok())
            .unwrap_or(0);
        Ok(count)
    }

    fn count_unified_schema_tables(&self) -> Result<usize, WasmSqliteError> {
        let mut count = 0usize;
        for table in crate::protocol::UNIFIED_SCHEMA_TABLES {
            if self.exists(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                &[(1, table)],
            )? {
                count += 1;
            }
        }
        Ok(count)
    }

    fn read_account_meta_raw(&self, key: &str) -> Result<Option<String>, WasmSqliteError> {
        let rows = self.query_text(
            "SELECT value_json FROM account_meta WHERE key = ?1",
            &[(1, key)],
            1,
        )?;
        Ok(rows
            .into_iter()
            .next()
            .and_then(|mut row| row.pop().flatten()))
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
                    self.stamp_local_state_generation()?;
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
                self.exec_raw(catbird_mls::storage::UNIFIED_SCHEMA_DDL)?;
            }
        }
        Ok(())
    }

    /// Runs the one-time stored Space URI rewrite ([`Self::rewrite_legacy_space_uris`]) when the
    /// database is opened, before anything reads a stored URI. The rewrite and its marker
    /// commit together, so an interrupted run starts again on the next open.
    /// TODO: remove before beta.
    fn rewrite_legacy_space_uris_on_open(&self) -> Result<(), WasmSqliteError> {
        self.transaction(|| {
            self.rewrite_legacy_space_uris(0)
                .map_err(|e| WasmSqliteError::Serialization(e.to_string()))
        })
    }

    /// Open an isolated in-memory unified SQLite database (`:memory:`) for
    /// deterministic WASM conformance replay (`T7-GOLDEN-50` / `Spec §6.1`).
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
            return Err(WasmSqliteError::Sqlite {
                code: ret,
                message: "Failed to open in-memory database".to_string(),
            });
        }

        let conn = Self {
            db,
            db_path: ":memory:".to_owned(),
        };
        let init_pragmas = Zeroizing::new(catbird_mls::storage::wasm_sqlite3mc_init_pragmas(
            &key_bytes,
        ));
        drop(key_bytes);
        let _ = conn.exec_raw_secret(&init_pragmas);
        drop(init_pragmas);
        conn.exec_raw("SELECT count(*) FROM sqlite_master;")?;
        conn.exec_raw(catbird_mls::storage::UNIFIED_SCHEMA_DDL)?;
        conn.stamp_local_state_generation()?;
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
            return Err(WasmSqliteError::Sqlite {
                code: SQLITE_BUSY,
                message: "durability requested inside an open transaction".into(),
            });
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

    /// Scoped read on `(version, scope, key_bytes)` in unified `openmls_kv`.
    pub fn kv_get_scoped(
        &self,
        version: u16,
        scope: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let sql = c"SELECT value_bytes FROM openmls_kv WHERE version = ?1 AND scope = ?2 AND key_bytes = ?3";
        let c_scope =
            CString::new(scope).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        let scope_len = sqlite_len_i32(scope.len())?;
        let key_len = sqlite_len_i32(key.len())?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();

        // SAFETY: `self.db` is an open `sqlite3*`, `sql` is a static NUL-terminated CStr (`nByte = -1`),
        // and `&mut raw_stmt` is a valid out-pointer.
        let ret = unsafe {
            sqlite3_prepare_v2(
                self.db,
                sql.as_ptr().cast(),
                -1,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK || raw_stmt.is_null() {
            return Err(self.last_error(ret));
        }
        let stmt = PreparedStmt(raw_stmt);

        // SAFETY: `stmt.0` is a live prepared statement; `c_scope` (`scope_len` non-negative bytes)
        // and `key` (`key_len` non-negative bytes) are valid buffers copied immediately by SQLite
        // under `SQLITE_TRANSIENT`.
        if unsafe { sqlite3_bind_int64(stmt.0, 1, version as i64) } != SQLITE_OK
            || unsafe {
                sqlite3_bind_text(
                    stmt.0,
                    2,
                    c_scope.as_ptr().cast(),
                    scope_len,
                    sqlite_transient(),
                )
            } != SQLITE_OK
            || unsafe {
                sqlite3_bind_blob(stmt.0, 3, key.as_ptr().cast(), key_len, sqlite_transient())
            } != SQLITE_OK
        {
            return Err(self.last_error(SQLITE_ERROR));
        }

        // SAFETY: `stmt.0` is prepared and all parameters are bound.
        let step = unsafe { sqlite3_step(stmt.0) };
        if step == SQLITE_ROW {
            // SAFETY: Column 0 is valid while `stmt.0` is positioned on `SQLITE_ROW`; calling
            // `sqlite3_column_blob` before `sqlite3_column_bytes` follows SQLite's conversion
            // ordering rule so `blob_ptr` stays valid for `blob_len` bytes until `stmt` drops.
            let blob_ptr = unsafe { sqlite3_column_blob(stmt.0, 0) };
            let blob_len = sqlite_nonneg_usize(unsafe { sqlite3_column_bytes(stmt.0, 0) });
            if blob_ptr.is_null() || blob_len == 0 {
                Ok(Some(Vec::new()))
            } else {
                // SAFETY: `blob_ptr` is non-null, `u8`-aligned, and valid for `blob_len > 0` bytes.
                let slice = unsafe { std::slice::from_raw_parts(blob_ptr.cast::<u8>(), blob_len) };
                Ok(Some(slice.to_vec()))
            }
        } else if step == SQLITE_DONE {
            Ok(None)
        } else {
            Err(self.last_error(step))
        }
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
            &[(1, version as i64)],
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
            &[(1, version as i64)],
            &[(3, key)],
        )
    }

    /// List all `key_bytes` in `(version, scope)` in unified `openmls_kv`.
    pub fn kv_list_keys_scoped(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<Vec<u8>>, WasmSqliteError> {
        let rows = self.query_text_int_blob(
            "SELECT key_bytes FROM openmls_kv WHERE version = ?1 AND scope = ?2 ORDER BY key_bytes ASC",
            &[(2, scope)],
            &[(1, version as i64)],
            1,
            &[0],
        )?;
        Ok(rows
            .into_iter()
            .map(|mut r| r.pop().and_then(|(_, b)| b).unwrap_or_default())
            .collect())
    }

    /// List all `(key_bytes, value_bytes)` in `(version, scope)` in unified `openmls_kv`.
    pub fn kv_list_entries_scoped(
        &self,
        version: u16,
        scope: &str,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, WasmSqliteError> {
        let rows = self.query_text_int_blob(
            "SELECT key_bytes, value_bytes FROM openmls_kv WHERE version = ?1 AND scope = ?2 ORDER BY key_bytes ASC",
            &[(2, scope)],
            &[(1, version as i64)],
            2,
            &[0, 1],
        )?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let k = r.first().and_then(|(_, b)| b.clone()).unwrap_or_default();
                let v = r.get(1).and_then(|(_, b)| b.clone()).unwrap_or_default();
                (k, v)
            })
            .collect())
    }

    /// Count all rows in `openmls_kv`.
    pub fn kv_count_all_rows(&self) -> Result<usize, WasmSqliteError> {
        let rows = self.query_text("SELECT COUNT(*) FROM openmls_kv", &[], 1)?;
        let count = rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| v.as_deref())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        Ok(count)
    }

    /// Prepare a SQL statement, bind text parameters, execute, and return nothing.
    ///
    /// `params` is a list of `(index, value)` pairs where index is 1-based.
    pub fn exec_with_text_params(
        &self,
        sql: &str,
        params: &[(i32, &str)],
    ) -> Result<(), WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let c_sql = CString::new(sql).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();

        // SAFETY: `self.db` is an open `sqlite3*`, `c_sql` is NUL-terminated, and `&mut raw_stmt`
        // is a valid out-pointer.
        let ret = unsafe {
            sqlite3_prepare_v2(
                self.db,
                c_sql.as_ptr().cast(),
                -1,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK || raw_stmt.is_null() {
            return Err(self.last_error(ret));
        }
        let stmt = PreparedStmt(raw_stmt);

        for &(idx, val) in params {
            let c_val =
                CString::new(val).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
            let val_len = sqlite_len_i32(val.len())?;
            // SAFETY: `stmt.0` is live; `c_val` points to `val_len` non-negative readable bytes
            // copied immediately by SQLite under `SQLITE_TRANSIENT`.
            let ret = unsafe {
                sqlite3_bind_text(
                    stmt.0,
                    idx,
                    c_val.as_ptr().cast(),
                    val_len,
                    sqlite_transient(),
                )
            };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        // SAFETY: `stmt.0` is prepared and all parameters are bound.
        let step = unsafe { sqlite3_step(stmt.0) };
        if step != SQLITE_DONE {
            return Err(self.last_error(step));
        }
        Ok(())
    }

    /// Prepare a SQL statement, bind text and integer parameters, execute.
    pub fn exec_with_mixed_params(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
        int_params: &[(i32, i64)],
    ) -> Result<(), WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let c_sql = CString::new(sql).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();

        // SAFETY: `self.db` is an open `sqlite3*`, `c_sql` is NUL-terminated, and `&mut raw_stmt`
        // is a valid out-pointer.
        let ret = unsafe {
            sqlite3_prepare_v2(
                self.db,
                c_sql.as_ptr().cast(),
                -1,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK || raw_stmt.is_null() {
            return Err(self.last_error(ret));
        }
        let stmt = PreparedStmt(raw_stmt);

        for &(idx, val) in text_params {
            let c_val =
                CString::new(val).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
            let val_len = sqlite_len_i32(val.len())?;
            // SAFETY: `stmt.0` is live; `c_val` is valid for `val_len` non-negative bytes and
            // copied immediately under `SQLITE_TRANSIENT`.
            let ret = unsafe {
                sqlite3_bind_text(
                    stmt.0,
                    idx,
                    c_val.as_ptr().cast(),
                    val_len,
                    sqlite_transient(),
                )
            };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        for &(idx, val) in int_params {
            // SAFETY: `stmt.0` is a live prepared statement.
            let ret = unsafe { sqlite3_bind_int64(stmt.0, idx, val) };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        // SAFETY: `stmt.0` is prepared and all parameters are bound.
        let step = unsafe { sqlite3_step(stmt.0) };
        if step != SQLITE_DONE {
            return Err(self.last_error(step));
        }
        Ok(())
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
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let c_sql = CString::new(sql).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();

        // SAFETY: `self.db` is an open `sqlite3*`, `c_sql` is NUL-terminated, and `&mut raw_stmt`
        // is a valid out-pointer.
        let ret = unsafe {
            sqlite3_prepare_v2(
                self.db,
                c_sql.as_ptr().cast(),
                -1,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK || raw_stmt.is_null() {
            return Err(self.last_error(ret));
        }
        let stmt = PreparedStmt(raw_stmt);

        for &(idx, val) in text_params {
            let c_val =
                CString::new(val).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
            let val_len = sqlite_len_i32(val.len())?;
            // SAFETY: `stmt.0` is live; `c_val` is valid for `val_len` non-negative bytes and
            // copied immediately under `SQLITE_TRANSIENT`.
            let ret = unsafe {
                sqlite3_bind_text(
                    stmt.0,
                    idx,
                    c_val.as_ptr().cast(),
                    val_len,
                    sqlite_transient(),
                )
            };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        for &(idx, val) in int_params {
            // SAFETY: `stmt.0` is a live prepared statement.
            let ret = unsafe { sqlite3_bind_int64(stmt.0, idx, val) };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        for &(idx, val) in blob_params {
            let val_len = sqlite_len_i32(val.len())?;
            // SAFETY: `stmt.0` is live; `val.as_ptr()` is valid for `val_len` non-negative bytes
            // and copied immediately under `SQLITE_TRANSIENT`.
            let ret = unsafe {
                sqlite3_bind_blob(
                    stmt.0,
                    idx,
                    val.as_ptr().cast(),
                    val_len,
                    sqlite_transient(),
                )
            };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        // SAFETY: `stmt.0` is prepared and all parameters are bound.
        let step = unsafe { sqlite3_step(stmt.0) };
        if step != SQLITE_DONE {
            return Err(self.last_error(step));
        }
        Ok(())
    }

    pub fn exec_with_text_and_blob_params(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
        blob_params: &[(i32, &[u8])],
    ) -> Result<(), WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let c_sql = CString::new(sql).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();

        // SAFETY: `self.db` is an open `sqlite3*`, `c_sql` is NUL-terminated, and `&mut raw_stmt`
        // is a valid out-pointer.
        let ret = unsafe {
            sqlite3_prepare_v2(
                self.db,
                c_sql.as_ptr().cast(),
                -1,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK || raw_stmt.is_null() {
            return Err(self.last_error(ret));
        }
        let stmt = PreparedStmt(raw_stmt);

        for &(idx, val) in text_params {
            let c_val =
                CString::new(val).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
            let val_len = sqlite_len_i32(val.len())?;
            // SAFETY: `stmt.0` is live; `c_val` is valid for `val_len` non-negative bytes and
            // copied immediately under `SQLITE_TRANSIENT`.
            let ret = unsafe {
                sqlite3_bind_text(
                    stmt.0,
                    idx,
                    c_val.as_ptr().cast(),
                    val_len,
                    sqlite_transient(),
                )
            };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        for &(idx, val) in blob_params {
            let val_len = sqlite_len_i32(val.len())?;
            // SAFETY: `stmt.0` is live; `val.as_ptr()` is valid for `val_len` non-negative bytes
            // and copied immediately under `SQLITE_TRANSIENT`.
            let ret = unsafe {
                sqlite3_bind_blob(
                    stmt.0,
                    idx,
                    val.as_ptr().cast(),
                    val_len,
                    sqlite_transient(),
                )
            };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        // SAFETY: `stmt.0` is prepared and all parameters are bound.
        let step = unsafe { sqlite3_step(stmt.0) };
        if step != SQLITE_DONE {
            return Err(self.last_error(step));
        }
        Ok(())
    }

    /// Query rows with text params. Returns column values as strings for each row.
    pub fn query_text(
        &self,
        sql: &str,
        params: &[(i32, &str)],
        col_count: usize,
    ) -> Result<Vec<Vec<Option<String>>>, WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let _ = sqlite_col_idx(col_count)?;
        let c_sql = CString::new(sql).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();

        // SAFETY: `self.db` is an open `sqlite3*`, `c_sql` is NUL-terminated, and `&mut raw_stmt`
        // is a valid out-pointer.
        let ret = unsafe {
            sqlite3_prepare_v2(
                self.db,
                c_sql.as_ptr().cast(),
                -1,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK || raw_stmt.is_null() {
            return Err(self.last_error(ret));
        }
        let stmt = PreparedStmt(raw_stmt);

        for &(idx, val) in params {
            let c_val =
                CString::new(val).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
            let val_len = sqlite_len_i32(val.len())?;
            // SAFETY: `stmt.0` is live; `c_val` is valid for `val_len` non-negative bytes and
            // copied immediately under `SQLITE_TRANSIENT`.
            let ret = unsafe {
                sqlite3_bind_text(
                    stmt.0,
                    idx,
                    c_val.as_ptr().cast(),
                    val_len,
                    sqlite_transient(),
                )
            };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        let mut rows = Vec::new();
        loop {
            // SAFETY: `stmt.0` is prepared and bound.
            let step = unsafe { sqlite3_step(stmt.0) };
            if step == SQLITE_ROW {
                let mut row = Vec::with_capacity(col_count);
                for i in 0..col_count {
                    let col = sqlite_col_idx(i)?;
                    // SAFETY: `stmt.0` is positioned on `SQLITE_ROW`; non-null `sqlite3_column_text`
                    // returns a NUL-terminated UTF-8 buffer valid until the next step/finalize.
                    let ptr = unsafe { sqlite3_column_text(stmt.0, col) };
                    if ptr.is_null() {
                        row.push(None);
                    } else {
                        // SAFETY: `ptr` is non-null, NUL-terminated by SQLite, and copied immediately.
                        let c_str = unsafe { std::ffi::CStr::from_ptr(ptr.cast()) };
                        row.push(Some(c_str.to_string_lossy().into_owned()));
                    }
                }
                rows.push(row);
            } else if step == SQLITE_DONE {
                break;
            } else {
                return Err(self.last_error(step));
            }
        }

        Ok(rows)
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
        let c_sql = CString::new(sql).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();

        // SAFETY: `self.db` is an open `sqlite3*`, `c_sql` is NUL-terminated, and `&mut raw_stmt`
        // is a valid out-pointer.
        let ret = unsafe {
            sqlite3_prepare_v2(
                self.db,
                c_sql.as_ptr().cast(),
                -1,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK || raw_stmt.is_null() {
            return Err(self.last_error(ret));
        }
        let stmt = PreparedStmt(raw_stmt);

        for &(idx, val) in text_params {
            let c_val =
                CString::new(val).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
            let val_len = sqlite_len_i32(val.len())?;
            // SAFETY: `stmt.0` is live; `c_val` is valid for `val_len` non-negative bytes and
            // copied immediately under `SQLITE_TRANSIENT`.
            let ret = unsafe {
                sqlite3_bind_text(
                    stmt.0,
                    idx,
                    c_val.as_ptr().cast(),
                    val_len,
                    sqlite_transient(),
                )
            };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        for &(idx, val) in int_params {
            // SAFETY: `stmt.0` is a live prepared statement.
            let ret = unsafe { sqlite3_bind_int64(stmt.0, idx, val) };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        let mut rows = Vec::new();
        loop {
            // SAFETY: `stmt.0` is prepared and bound.
            let step = unsafe { sqlite3_step(stmt.0) };
            if step == SQLITE_ROW {
                let mut row = Vec::with_capacity(col_count);
                for i in 0..col_count {
                    let col = sqlite_col_idx(i)?;
                    // SAFETY: `stmt.0` is positioned on `SQLITE_ROW`; non-null `sqlite3_column_text`
                    // returns a NUL-terminated UTF-8 buffer valid until the next step/finalize.
                    let ptr = unsafe { sqlite3_column_text(stmt.0, col) };
                    if ptr.is_null() {
                        row.push(None);
                    } else {
                        // SAFETY: `ptr` is non-null, NUL-terminated by SQLite, and copied immediately.
                        let c_str = unsafe { std::ffi::CStr::from_ptr(ptr.cast()) };
                        row.push(Some(c_str.to_string_lossy().into_owned()));
                    }
                }
                rows.push(row);
            } else if step == SQLITE_DONE {
                break;
            } else {
                return Err(self.last_error(step));
            }
        }

        Ok(rows)
    }

    /// Query rows with text + int params, returning a heterogeneous row
    /// shape where some columns are textual and some are BLOBs.
    ///
    /// `text_cols` is the set of column indices (0-based) that should be
    /// decoded as UTF-8 strings via `sqlite3_column_text`. Every other
    /// column up to `col_count` is read as a raw BLOB via
    /// `sqlite3_column_blob`. Each row is returned as a vector of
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
        let c_sql = CString::new(sql).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();

        // SAFETY: `self.db` is an open `sqlite3*`, `c_sql` is NUL-terminated, and `&mut raw_stmt`
        // is a valid out-pointer.
        let ret = unsafe {
            sqlite3_prepare_v2(
                self.db,
                c_sql.as_ptr().cast(),
                -1,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK || raw_stmt.is_null() {
            return Err(self.last_error(ret));
        }
        let stmt = PreparedStmt(raw_stmt);

        for &(idx, val) in text_params {
            let c_val =
                CString::new(val).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
            let val_len = sqlite_len_i32(val.len())?;
            // SAFETY: `stmt.0` is live; `c_val` is valid for `val_len` non-negative bytes and
            // copied immediately under `SQLITE_TRANSIENT`.
            let ret = unsafe {
                sqlite3_bind_text(
                    stmt.0,
                    idx,
                    c_val.as_ptr().cast(),
                    val_len,
                    sqlite_transient(),
                )
            };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        for &(idx, val) in int_params {
            // SAFETY: `stmt.0` is a live prepared statement.
            let ret = unsafe { sqlite3_bind_int64(stmt.0, idx, val) };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        let blob_set: std::collections::HashSet<usize> = blob_cols.iter().copied().collect();
        let mut rows = Vec::new();
        loop {
            // SAFETY: `stmt.0` is prepared and bound.
            let step = unsafe { sqlite3_step(stmt.0) };
            if step == SQLITE_ROW {
                let mut row = Vec::with_capacity(col_count);
                for i in 0..col_count {
                    let col = sqlite_col_idx(i)?;
                    if blob_set.contains(&i) {
                        // SAFETY: `stmt.0` is on `SQLITE_ROW`; `sqlite3_column_blob` precedes
                        // `sqlite3_column_bytes` per SQLite's pointer-stability rule.
                        let blob_ptr = unsafe { sqlite3_column_blob(stmt.0, col) };
                        let blob_len =
                            sqlite_nonneg_usize(unsafe { sqlite3_column_bytes(stmt.0, col) });
                        if blob_ptr.is_null() || blob_len == 0 {
                            row.push((None, None));
                        } else {
                            // SAFETY: `blob_ptr` is non-null, `u8`-aligned, and valid for `blob_len` bytes.
                            let slice = unsafe {
                                std::slice::from_raw_parts(blob_ptr.cast::<u8>(), blob_len)
                            };
                            row.push((None, Some(slice.to_vec())));
                        }
                    } else {
                        // SAFETY: `stmt.0` is on `SQLITE_ROW`; non-null `sqlite3_column_text`
                        // returns a NUL-terminated buffer valid until the next step/finalize.
                        let ptr = unsafe { sqlite3_column_text(stmt.0, col) };
                        if ptr.is_null() {
                            row.push((None, None));
                        } else {
                            // SAFETY: `ptr` is non-null, NUL-terminated, and copied immediately.
                            let c_str = unsafe { std::ffi::CStr::from_ptr(ptr.cast()) };
                            row.push((Some(c_str.to_string_lossy().into_owned()), None));
                        }
                    }
                }
                rows.push(row);
            } else if step == SQLITE_DONE {
                break;
            } else {
                return Err(self.last_error(step));
            }
        }

        Ok(rows)
    }

    /// Query that returns blob data from column 0.
    pub fn query_blob(
        &self,
        sql: &str,
        text_params: &[(i32, &str)],
    ) -> Result<Option<Vec<u8>>, WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let c_sql = CString::new(sql).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
        let mut raw_stmt: *mut sqlite3_stmt = std::ptr::null_mut();

        // SAFETY: `self.db` is an open `sqlite3*`, `c_sql` is NUL-terminated, and `&mut raw_stmt`
        // is a valid out-pointer.
        let ret = unsafe {
            sqlite3_prepare_v2(
                self.db,
                c_sql.as_ptr().cast(),
                -1,
                &mut raw_stmt,
                std::ptr::null_mut(),
            )
        };
        if ret != SQLITE_OK || raw_stmt.is_null() {
            return Err(self.last_error(ret));
        }
        let stmt = PreparedStmt(raw_stmt);

        for &(idx, val) in text_params {
            let c_val =
                CString::new(val).map_err(|e| WasmSqliteError::Serialization(e.to_string()))?;
            let val_len = sqlite_len_i32(val.len())?;
            // SAFETY: `stmt.0` is live; `c_val` is valid for `val_len` non-negative bytes and
            // copied immediately under `SQLITE_TRANSIENT`.
            let ret = unsafe {
                sqlite3_bind_text(
                    stmt.0,
                    idx,
                    c_val.as_ptr().cast(),
                    val_len,
                    sqlite_transient(),
                )
            };
            if ret != SQLITE_OK {
                return Err(self.last_error(ret));
            }
        }

        // SAFETY: `stmt.0` is prepared and bound.
        let step = unsafe { sqlite3_step(stmt.0) };
        if step == SQLITE_ROW {
            // SAFETY: `stmt.0` is on `SQLITE_ROW`; `sqlite3_column_blob` precedes
            // `sqlite3_column_bytes` per SQLite's pointer-stability rule.
            let blob_ptr = unsafe { sqlite3_column_blob(stmt.0, 0) };
            let blob_len = sqlite_nonneg_usize(unsafe { sqlite3_column_bytes(stmt.0, 0) });
            if blob_ptr.is_null() || blob_len == 0 {
                Ok(Some(Vec::new()))
            } else {
                // SAFETY: `blob_ptr` is non-null, `u8`-aligned, and valid for `blob_len` bytes.
                let slice = unsafe { std::slice::from_raw_parts(blob_ptr.cast::<u8>(), blob_len) };
                Ok(Some(slice.to_vec()))
            }
        } else if step == SQLITE_DONE {
            Ok(None)
        } else {
            Err(self.last_error(step))
        }
    }

    /// Check if a row exists (returns true if query returns at least one row).
    pub fn exists(&self, sql: &str, params: &[(i32, &str)]) -> Result<bool, WasmSqliteError> {
        crate::browser_session::check()
            .map_err(|error| WasmSqliteError::Serialization(error.into()))?;
        let rows = self.query_text(sql, params, 1)?;
        Ok(!rows.is_empty())
    }

    /// The stored message `message_id`, whatever its conversation or seq.
    pub fn get_message(
        &self,
        message_id: &str,
    ) -> Result<Option<catbird_mls::storage::MessageRow>, catbird_mls::MLSError> {
        let rows = self
            .query_text_int_blob(
                "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, sender_device_id, plaintext_json, created_at_ms, is_own \
                 FROM messages WHERE message_id = ?1",
                &[(1, message_id)],
                &[],
                10,
                &[2],
            )
            .map_err(map_wasm_mls_err)?;
        Ok(rows.first().map(|row| message_row(row)))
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
        let rows = self.query_text_int_blob(
            "SELECT state_key, value_bytes FROM labyrinth_state WHERE substr(state_key, 1, length(?1)) = ?1",
            &[(1, prefix)], &[], 2, &[1],
        ).map_err(map_wasm_mls_err)?;
        for row in rows {
            let (cid, did) = row[0]
                .0
                .as_deref()
                .and_then(|s| s.strip_prefix(prefix))
                .and_then(|s| s.find(":did:").map(|n| (&s[..n], &s[n + 1..])))
                .ok_or_else(|| MLSError::Internal("invalid stored deletion key".into()))?;
            let marker = row[1]
                .1
                .as_deref()
                .and_then(AppliedAccountDeletion::decode)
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
        use catbird_mls::storage::driver_wasm::WasmSqlBackend;
        use catbird_mls::MLSError;

        self.scrub_direct_request_openings(cid, did, marker)?;
        let rows = self.query_text(
            "SELECT m.message_id, m.seq, COALESCE(
                json_extract(CAST(s.value_bytes AS TEXT), '$.issued_at_ms'),
                json_extract(json_extract(CAST(e.value_bytes AS TEXT), '$.sequencer_receipt_json'), '$.issued_at_ms'),
                json_extract(CAST(u.value_bytes AS TEXT), '$.receipt.issuedAtMs'), m.created_at_ms)
             FROM messages m
             LEFT JOIN labyrinth_state s ON s.state_key = 'c33_opening_receipt:' || ?1 || ':' || m.message_id
             LEFT JOIN labyrinth_state e ON e.state_key = 'native.message:' || ?1 || ':' || m.message_id
             LEFT JOIN labyrinth_state u ON u.state_key = 'native.unavailable:' || ?1 || ':' || m.message_id
             WHERE m.conversation_id = ?1 AND m.sender_did = ?2",
            &[(1, cid), (2, did)], 3,
        ).map_err(map_wasm_mls_err)?;
        let covered = |row: &[Option<String>]| -> Result<bool, MLSError> {
            let seq = row[1]
                .as_deref()
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| MLSError::Internal("missing deletion candidate sequence".into()))?;
            let issued = row[2]
                .as_deref()
                .map(str::parse::<i64>)
                .transpose()
                .map_err(|_| MLSError::Internal("invalid deletion candidate issue time".into()))?;
            Ok(marker.covers(seq, issued))
        };
        for row in rows {
            if covered(&row)? {
                let id = row[0]
                    .as_deref()
                    .ok_or_else(|| MLSError::Internal("missing message id".into()))?;
                self.delete_message(cid, id)?;
                self.delete_labyrinth_state_key(&format!("native.message:{cid}:{id}"))?;
                self.delete_labyrinth_state_key(&chat_wire::unavailable_message_key(cid, id))?;
                self.delete_labyrinth_state_key(&chat_wire::undecryptable_evidence_key(cid, id))?;
            }
        }
        let prefix = format!("native.message:{cid}:");
        let evidence = self.query_text(
            "WITH frames AS (
                SELECT state_key, json_extract(CAST(value_bytes AS TEXT), '$.sequencer_receipt_json') AS receipt
                FROM labyrinth_state WHERE substr(state_key, 1, length(?1)) = ?1
             ) SELECT state_key, json_extract(receipt, '$.seq'), json_extract(receipt, '$.issued_at_ms')
             FROM frames WHERE substr(json_extract(receipt, '$.sender_device_did_url'), 1, length(?2)+1) = ?2 || '#'",
            &[(1, &prefix), (2, did)], 3,
        ).map_err(map_wasm_mls_err)?;
        for row in evidence {
            if covered(&row)? {
                let key = row[0]
                    .as_deref()
                    .ok_or_else(|| MLSError::Internal("missing frame key".into()))?;
                self.delete_labyrinth_state_key(key)?;
            }
        }
        let queued = self.query_text(
            "SELECT item_id, seq, COALESCE(
                json_extract(json_extract(CAST(payload_bytes AS TEXT), '$.sequencer_receipt_json'), '$.issued_at_ms'),
                json_extract(CAST(payload_bytes AS TEXT), '$.created_at_ms'))
             FROM labyrinth_queue WHERE conversation_id = ?1 AND json_extract(CAST(payload_bytes AS TEXT), '$.sender_did') = ?2",
            &[(1, cid), (2, did)], 3,
        ).map_err(map_wasm_mls_err)?;
        for row in queued {
            if covered(&row)? {
                let id = row[0]
                    .as_deref()
                    .ok_or_else(|| MLSError::Internal("missing queue id".into()))?;
                self.dequeue_labyrinth_item(id)?;
            }
        }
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

    /// Wipe all rows across all 15 unified schema tables inside one immediate transaction.
    pub fn wipe_all_tables(&self) -> Result<(), catbird_mls::MLSError> {
        self.transaction(|| {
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
            ] {
                self.exec_raw(&format!("DELETE FROM {table};"))?;
            }
            Ok::<(), WasmSqliteError>(())
        })
        .map_err(map_wasm_mls_err)?;
        self.ensure_durable().map_err(map_wasm_mls_err)
    }

    /// Unlink a closed database path (and any `-journal`, `-wal`, `-shm` sidecars) from the
    /// encrypted OPFS SAH pool VFS.
    pub fn delete_opfs_database(db_path: &str) -> Result<(), WasmSqliteError> {
        if OPEN_DATABASES.with(|paths| paths.borrow().contains(db_path)) {
            return Err(WasmSqliteError::Sqlite {
                code: SQLITE_BUSY,
                message: "Cannot delete an open OPFS database".into(),
            });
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
                return Err(WasmSqliteError::Sqlite {
                    code: rc,
                    message: format!("Failed to delete OPFS database path {candidate}"),
                });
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
        let rows = self
            .query_text(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(payload_bytes)), 0) FROM labyrinth_queue",
                &[],
                2,
            )
            .map_err(map_wasm_mls_err)?;
        let Some(row) = rows.into_iter().next() else {
            return Ok((0, 0));
        };
        let count = row[0]
            .as_deref()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let bytes = row[1]
            .as_deref()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        Ok((count, bytes))
    }

    /// Minimum sequenced `seq >= 1` among unflushed `labyrinth_queue` rows for `conversation_id`.
    pub fn min_labyrinth_queue_seq(
        &self,
        conversation_id: &str,
    ) -> Result<Option<i64>, catbird_mls::MLSError> {
        let rows = self
            .query_text(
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
                1,
            )
            .map_err(map_wasm_mls_err)?;
        Ok(rows
            .into_iter()
            .next()
            .and_then(|r| r[0].as_deref().and_then(|s| s.parse::<i64>().ok()))
            .filter(|seq| *seq >= 1))
    }

    /// Extract the last error message from the database handle.
    pub fn last_error(&self, code: i32) -> WasmSqliteError {
        // SAFETY: `self.db` is a valid open `sqlite3*` handle in this single-threaded Worker;
        // `sqlite3_errmsg` returns either null or a NUL-terminated string valid until the next
        // SQLite API call on `self.db`, and we copy it into an owned `String` immediately.
        let msg = unsafe {
            let ptr = sqlite3_errmsg(self.db);
            if ptr.is_null() {
                "unknown error".to_string()
            } else {
                let c_str = std::ffi::CStr::from_ptr(ptr.cast());
                c_str.to_string_lossy().into_owned()
            }
        };
        WasmSqliteError::Sqlite { code, message: msg }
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
        if !self.db.is_null() {
            // SAFETY: `self.db` was opened by `sqlite3_open_v2`, is uniquely owned by `self`,
            // and all `PreparedStmt` borrows on `&self` have ended before `Drop::drop` runs.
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
fn message_row(r: &[(Option<String>, Option<Vec<u8>>)]) -> catbird_mls::storage::MessageRow {
    catbird_mls::storage::MessageRow {
        message_id: r[0].0.clone().unwrap_or_default(),
        conversation_id: r[1].0.clone().unwrap_or_default(),
        group_id: r[2].1.clone().unwrap_or_default(),
        epoch: r[3].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
        seq: r[4].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
        sender_did: r[5].0.clone().unwrap_or_default(),
        sender_device_id: r[6].0.clone().unwrap_or_default(),
        plaintext_json: r[7].0.clone().unwrap_or_default(),
        created_at_ms: r[8].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
        is_own: r[9].0.as_deref() == Some("1"),
    }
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
        let rows = self
            .query_text(
                "SELECT value_json FROM account_meta WHERE key = ?1 LIMIT 1",
                &[(1, key)],
                1,
            )
            .map_err(map_wasm_mls_err)?;
        Ok(rows.into_iter().next().and_then(|mut r| r.pop().flatten()))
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
        let rows = self
            .query_text_int_blob(
                "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, space_uri, title, unread_count, updated_at_ms \
                 FROM conversations WHERE conversation_id = ?1 LIMIT 1",
                &[(1, conversation_id)],
                &[],
                10,
                &[1],
            )
            .map_err(map_wasm_mls_err)?;
        let Some(r) = rows.into_iter().next() else {
            return Ok(None);
        };
        Ok(Some(catbird_mls::storage::ConversationRow {
            conversation_id: r[0].0.clone().unwrap_or_default(),
            group_id: r[1].1.clone().unwrap_or_default(),
            generation: r[2].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            epoch: r[3].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            last_seq: r[4].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            sequencer_did: r[5].0.clone().unwrap_or_default(),
            space_uri: r[6].0.clone(),
            title: r[7].0.clone(),
            unread_count: r[8].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            updated_at_ms: r[9].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
        }))
    }

    fn list_conversations(
        &self,
        before_updated_ms: Option<i64>,
        limit: usize,
    ) -> Result<Vec<catbird_mls::storage::ConversationRow>, catbird_mls::MLSError> {
        let bound = before_updated_ms.unwrap_or(i64::MAX);
        let rows = self
            .query_text_int_blob(
                "SELECT conversation_id, group_id, generation, epoch, last_seq, sequencer_did, space_uri, title, unread_count, updated_at_ms \
                 FROM conversations WHERE updated_at_ms < ?1 ORDER BY updated_at_ms DESC, conversation_id ASC LIMIT ?2",
                &[],
                &[(1, bound), (2, limit as i64)],
                10,
                &[1],
            )
            .map_err(map_wasm_mls_err)?;
        Ok(rows
            .into_iter()
            .map(|r| catbird_mls::storage::ConversationRow {
                conversation_id: r[0].0.clone().unwrap_or_default(),
                group_id: r[1].1.clone().unwrap_or_default(),
                generation: r[2].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
                epoch: r[3].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
                last_seq: r[4].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
                sequencer_did: r[5].0.clone().unwrap_or_default(),
                space_uri: r[6].0.clone(),
                title: r[7].0.clone(),
                unread_count: r[8].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
                updated_at_ms: r[9].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            })
            .collect())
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
        let rows = self
            .query_text_int_blob(
                "SELECT message_id, conversation_id, group_id, epoch, seq, sender_did, sender_device_id, plaintext_json, created_at_ms, is_own \
                 FROM messages WHERE conversation_id = ?1 AND seq < ?2 ORDER BY seq DESC LIMIT ?3",
                &[(1, conversation_id)],
                &[(2, bound), (3, limit as i64)],
                10,
                &[2],
            )
            .map_err(map_wasm_mls_err)?;
        Ok(rows.iter().map(|row| message_row(row)).collect())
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
        let rows = self
            .query_text(
                "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                 FROM requests WHERE request_id = ?1 LIMIT 1",
                &[(1, request_id)],
                10,
            )
            .map_err(map_wasm_mls_err)?;
        let Some(r) = rows.into_iter().next() else {
            return Ok(None);
        };
        Ok(Some(catbird_mls::storage::RequestRow {
            request_id: r[0].clone().unwrap_or_default(),
            conversation_id: r[1].clone().unwrap_or_default(),
            sender_did: r[2].clone().unwrap_or_default(),
            recipient_did: r[3].clone().unwrap_or_default(),
            consent: r[4].clone().unwrap_or_default(),
            first_message_id: r[5].clone(),
            first_message_archived: r[6].as_deref() == Some("1"),
            payload_json: r[7].clone().unwrap_or_default(),
            expires_at_ms: r[8].as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            updated_at_ms: r[9].as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
        }))
    }

    fn list_requests(
        &self,
        consent_filter: Option<&str>,
    ) -> Result<Vec<catbird_mls::storage::RequestRow>, catbird_mls::MLSError> {
        let rows = if let Some(filter) = consent_filter {
            match filter {
                "pending" => self.query_text(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent IN ('pending', 'incomingPending', 'outgoingPending', 'incoming_pending', 'outgoing_pending') ORDER BY updated_at_ms DESC, request_id ASC",
                    &[],
                    10,
                ),
                "incomingPending" | "incoming_pending" => self.query_text(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent IN ('incomingPending', 'incoming_pending') ORDER BY updated_at_ms DESC, request_id ASC",
                    &[],
                    10,
                ),
                "outgoingPending" | "outgoing_pending" => self.query_text(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent IN ('outgoingPending', 'outgoing_pending') ORDER BY updated_at_ms DESC, request_id ASC",
                    &[],
                    10,
                ),
                "declined" | "closed" => self.query_text(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent IN ('declined', 'closed') ORDER BY updated_at_ms DESC, request_id ASC",
                    &[],
                    10,
                ),
                _ => self.query_text(
                    "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                     FROM requests WHERE consent = ?1 ORDER BY updated_at_ms DESC, request_id ASC",
                    &[(1, filter)],
                    10,
                ),
            }
        } else {
            self.query_text(
                "SELECT request_id, conversation_id, sender_did, recipient_did, consent, first_message_id, first_message_archived, payload_json, expires_at_ms, updated_at_ms \
                 FROM requests ORDER BY updated_at_ms DESC, request_id ASC",
                &[],
                10,
            )
        }
        .map_err(map_wasm_mls_err)?;
        Ok(rows
            .into_iter()
            .map(|r| catbird_mls::storage::RequestRow {
                request_id: r[0].clone().unwrap_or_default(),
                conversation_id: r[1].clone().unwrap_or_default(),
                sender_did: r[2].clone().unwrap_or_default(),
                recipient_did: r[3].clone().unwrap_or_default(),
                consent: r[4].clone().unwrap_or_default(),
                first_message_id: r[5].clone(),
                first_message_archived: r[6].as_deref() == Some("1"),
                payload_json: r[7].clone().unwrap_or_default(),
                expires_at_ms: r[8].as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
                updated_at_ms: r[9].as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            })
            .collect())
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
        let rows = self
            .query_text_int_blob(
                "SELECT conversation_id, metadata_version, epoch, title, description, avatar_setter_did, avatar_blob_cid, avatar_sym_key, avatar_sha256, avatar_mime_type, metadata_json, updated_at_ms \
                 FROM group_metadata_cache WHERE conversation_id = ?1 LIMIT 1",
                &[(1, conversation_id)],
                &[],
                12,
                &[7, 8],
            )
            .map_err(map_wasm_mls_err)?;
        let Some(r) = rows.into_iter().next() else {
            return Ok(None);
        };
        Ok(Some(catbird_mls::storage::GroupMetadataRow {
            conversation_id: r[0].0.clone().unwrap_or_default(),
            metadata_version: r[1].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            epoch: r[2].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            title: r[3].0.clone(),
            description: r[4].0.clone(),
            avatar_setter_did: r[5].0.clone(),
            avatar_blob_cid: r[6].0.clone(),
            avatar_sym_key: r[7].1.clone().filter(|b| !b.is_empty()),
            avatar_sha256: r[8].1.clone().filter(|b| !b.is_empty()),
            avatar_mime_type: r[9].0.clone(),
            metadata_json: r[10].0.clone().unwrap_or_default(),
            updated_at_ms: r[11].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
        }))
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
        let rows = self
            .query_text(
                "SELECT journal_id, op_type, epoch_seq, state_json, status, created_at_ms, updated_at_ms \
                 FROM mutation_journal WHERE status != 'done' ORDER BY created_at_ms ASC",
                &[],
                7,
            )
            .map_err(map_wasm_mls_err)?;
        Ok(rows
            .into_iter()
            .map(|r| catbird_mls::storage::MutationJournalRow {
                journal_id: r[0].clone().unwrap_or_default(),
                op_type: r[1].clone().unwrap_or_default(),
                epoch_seq: r[2].as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
                state_json: r[3].clone().unwrap_or_default(),
                status: r[4].clone().unwrap_or_default(),
                created_at_ms: r[5].as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
                updated_at_ms: r[6].as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            })
            .collect())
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
        let rows = self
            .query_text(
                "SELECT did, home_ds_did, home_ds_endpoint, pds_endpoint, resolved_at_ms \
                 FROM routing_cache WHERE did = ?1 LIMIT 1",
                &[(1, did)],
                5,
            )
            .map_err(map_wasm_mls_err)?;
        let Some(r) = rows.into_iter().next() else {
            return Ok(None);
        };
        Ok(Some(catbird_mls::storage::RoutingCacheRow {
            did: r[0].clone().unwrap_or_default(),
            home_ds_did: r[1].clone().unwrap_or_default(),
            home_ds_endpoint: r[2].clone(),
            pds_endpoint: r[3].clone(),
            resolved_at_ms: r[4].as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
        }))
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
        self.exec_with_text_int_blob_params(
            "INSERT OR REPLACE INTO labyrinth_queue \
             (item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            &[
                (1, &row.item_id),
                (2, &row.conversation_id),
                (3, &row.group_id_hex),
            ],
            &[(4, row.seq), (6, row.created_at_ms)],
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
        let rows = if let Some(cid) = conversation_id {
            self.query_text_int_blob(
                "SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms \
                 FROM labyrinth_queue WHERE conversation_id = ?1 \
                 ORDER BY CASE WHEN seq >= 1 THEN seq ELSE 0 END ASC, created_at_ms ASC, item_id ASC LIMIT ?2",
                &[(1, cid)],
                &[(2, sql_limit)],
                6,
                &[4],
            )
        } else {
            self.query_text_int_blob(
                "SELECT item_id, conversation_id, group_id_hex, seq, payload_bytes, created_at_ms \
                 FROM labyrinth_queue \
                 ORDER BY CASE WHEN seq >= 1 THEN seq ELSE 0 END ASC, created_at_ms ASC, item_id ASC LIMIT ?1",
                &[],
                &[(1, sql_limit)],
                6,
                &[4],
            )
        }
        .map_err(map_wasm_mls_err)?;
        Ok(rows
            .into_iter()
            .map(|r| catbird_mls::storage::LabyrinthQueueRow {
                item_id: r[0].0.clone().unwrap_or_default(),
                conversation_id: r[1].0.clone().unwrap_or_default(),
                group_id_hex: r[2].0.clone().unwrap_or_default(),
                seq: r[3].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
                payload_bytes: r[4].1.clone().unwrap_or_default(),
                created_at_ms: r[5].0.as_deref().and_then(|s| s.parse().ok()).unwrap_or(0),
            })
            .collect())
    }

    fn dequeue_labyrinth_item(&self, item_id: &str) -> Result<(), catbird_mls::MLSError> {
        self.exec_with_text_params(
            "DELETE FROM labyrinth_queue WHERE item_id = ?1",
            &[(1, item_id)],
        )
        .map_err(map_wasm_mls_err)
    }
}

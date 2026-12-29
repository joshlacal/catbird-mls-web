//! Browser WASM `#[wasm_bindgen]` wrapper around unified `catbird_mls::client` + `WasmAccountDb` (`Spec §6.3`, `G2`, `D3`, `D4`, `I6`, `I8`, `I15`, `I16`).

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::rc::Rc;

use openmls::prelude::tls_codec::Serialize as TlsSerialize;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use catbird_mls::canonical_transport::derive_key_id;
use catbird_mls::client::{
    account_did_hash_hex, evaluate_spaces_eligibility, generate_otc_offer, normalize_account_did,
    personal_mailbox_space_uri, EnrollmentReceipt, LabyrinthBackupStatus, SpacesEligibilityInput,
    UploadedConversationAttachment,
};
use catbird_mls::requests::c33::{
    validate_direct_request_key_package_lifetime, DIRECT_REQUEST_KP_MIN_LIFETIME_SECS,
    RECOVERY_KP_MAX_LIFETIME_SECS,
};
use catbird_mls::storage::driver_wasm::{WasmAccountDb, WasmSqlBackend};
use catbird_mls::storage::OpenMlsKvProvider;
use catbird_mls::MLSError;

use crate::protocol::CIPHERSUITE;
use crate::sqlite_conn::SqliteConn;
use crate::wasm_util::{random_array, to_js_val, uuid_v4, TimerGuard};

pub(crate) fn mls_to_js_err(err: MLSError) -> JsValue {
    JsValue::from_str(&err.to_string())
}

/// The conversation Space of `cid` at `generation`, hosted by its sequencer.
pub(crate) fn conversation_space_uri(sequencer_did: &str, cid: &str, generation: i64) -> String {
    format!("at:space/{sequencer_did}/blue.catbird.partridge.conversation/{cid}-{generation}")
}

pub(crate) fn now_ms() -> i64 {
    js_sys::Date::now() as i64
}

pub(crate) fn now_secs() -> u64 {
    (js_sys::Date::now() / 1000.0).max(0.0) as u64
}

pub(crate) struct PendingOtcInitiator {
    pub(crate) session_id_hex: String,
    pub(crate) initiator: labyrinth::otc::Initiator,
    pub(crate) initiator_mlkem768_ek_len: u32,
    pub(crate) code_digest: Zeroizing<[u8; 32]>,
    pub(crate) finished_reply_digest: Option<Zeroizing<[u8; 32]>>,
}

#[derive(Clone)]
pub(crate) struct CachedEpochRoster {
    pub(crate) leaves: Vec<(String, String)>,
    pub(crate) leaves_with_keys: Vec<(String, String, [u8; 32])>,
    pub(crate) member_dids: Vec<String>,
}

pub(crate) const SERVICE_AUTH_TOKEN_MAX_AGE_MS: i64 = 40_000;
pub(crate) const SERVICE_AUTH_WARM_REFRESH_THRESHOLD_MS: i64 = 30_000;
pub(crate) const MAX_TOTAL_POOLED_AUTH_TOKENS: usize = 24;

#[derive(Clone)]
pub(crate) struct PooledServiceAuthToken {
    pub(crate) scope_key: String,
    pub(crate) token: Zeroizing<String>,
    pub(crate) minted_at_ms: i64,
}

#[derive(Default)]
pub(crate) struct ServiceAuthTokenPool {
    queued: HashMap<String, VecDeque<PooledServiceAuthToken>>,
    in_flight: HashMap<String, usize>,
    generation: u64,
}

impl ServiceAuthTokenPool {
    pub(crate) fn evict_expired(&mut self, now: i64, max_age_ms: i64) {
        self.queued.retain(|_, queue| {
            queue.retain(|entry| {
                let age_ms = now.saturating_sub(entry.minted_at_ms);
                (0..max_age_ms).contains(&age_ms)
            });
            !queue.is_empty()
        });
    }

    pub(crate) fn pop_valid(
        &mut self,
        nsid: &str,
        scope_key: &str,
        now: i64,
        max_age_ms: i64,
    ) -> Option<Zeroizing<String>> {
        self.evict_expired(now, max_age_ms);
        let mut popped = None;
        let remove_key = if let Some(queue) = self.queued.get_mut(nsid) {
            while let Some(entry) = queue.pop_front() {
                if entry.scope_key == scope_key {
                    popped = Some(entry.token);
                    break;
                }
            }
            queue.is_empty()
        } else {
            false
        };
        if remove_key {
            self.queued.remove(nsid);
        }
        popped
    }

    pub(crate) fn has_fresh(
        &mut self,
        nsid: &str,
        scope_key: &str,
        now: i64,
        max_age_ms: i64,
    ) -> bool {
        self.evict_expired(now, SERVICE_AUTH_TOKEN_MAX_AGE_MS);
        self.queued.get(nsid).is_some_and(|queue| {
            queue.iter().any(|entry| {
                let age_ms = now.saturating_sub(entry.minted_at_ms);
                entry.scope_key == scope_key && (0..max_age_ms).contains(&age_ms)
            })
        })
    }

    pub(crate) fn in_flight_for(&self, nsid: &str) -> usize {
        self.in_flight.get(nsid).copied().unwrap_or(0)
    }

    pub(crate) fn reserve_warm_slots(
        &mut self,
        nsid: &str,
        desired: usize,
        max_per_nsid: usize,
        now: i64,
    ) -> (usize, u64) {
        self.evict_expired(now, SERVICE_AUTH_TOKEN_MAX_AGE_MS);
        let nsid_queued = self.queued.get(nsid).map_or(0, VecDeque::len);
        let nsid_in_flight = self.in_flight_for(nsid);
        let nsid_target = desired.min(max_per_nsid);
        let nsid_needed = nsid_target.saturating_sub(nsid_queued.saturating_add(nsid_in_flight));
        if nsid_needed == 0 {
            return (0, self.generation);
        }
        let total_queued: usize = self.queued.values().map(VecDeque::len).sum();
        let total_in_flight: usize = self.in_flight.values().sum();
        let global_headroom = MAX_TOTAL_POOLED_AUTH_TOKENS
            .saturating_sub(total_queued.saturating_add(total_in_flight));
        let reserved = nsid_needed.min(global_headroom);
        if reserved > 0 {
            *self.in_flight.entry(nsid.to_string()).or_insert(0) += reserved;
        }
        (reserved, self.generation)
    }

    pub(crate) fn reserve_one_refresh_slot(
        &mut self,
        nsid: &str,
        max_per_nsid: usize,
        now: i64,
    ) -> Option<u64> {
        self.evict_expired(now, SERVICE_AUTH_TOKEN_MAX_AGE_MS);
        let nsid_queued = self.queued.get(nsid).map_or(0, VecDeque::len);
        let nsid_in_flight = self.in_flight_for(nsid);
        if nsid_in_flight > 0 || nsid_queued.saturating_add(nsid_in_flight) >= max_per_nsid {
            return None;
        }
        let total_queued: usize = self.queued.values().map(VecDeque::len).sum();
        let total_in_flight: usize = self.in_flight.values().sum();
        if total_queued.saturating_add(total_in_flight) >= MAX_TOTAL_POOLED_AUTH_TOKENS {
            return None;
        }
        *self.in_flight.entry(nsid.to_string()).or_insert(0) += 1;
        Some(self.generation)
    }

    pub(crate) fn release_in_flight(&mut self, nsid: &str, generation: u64, count: usize) {
        if self.generation != generation || count == 0 {
            return;
        }
        if let Some(slot) = self.in_flight.get_mut(nsid) {
            *slot = slot.saturating_sub(count);
            if *slot == 0 {
                self.in_flight.remove(nsid);
            }
        }
    }

    pub(crate) fn push(
        &mut self,
        nsid: &str,
        entry: PooledServiceAuthToken,
        generation: u64,
        max_per_nsid: usize,
        now: i64,
    ) -> bool {
        if self.generation != generation {
            return false;
        }
        self.evict_expired(now, SERVICE_AUTH_TOKEN_MAX_AGE_MS);
        let age_ms = now.saturating_sub(entry.minted_at_ms);
        if !(0..SERVICE_AUTH_TOKEN_MAX_AGE_MS).contains(&age_ms) {
            return false;
        }
        let nsid_queued = self.queued.get(nsid).map_or(0, VecDeque::len);
        let total_queued: usize = self.queued.values().map(VecDeque::len).sum();
        if nsid_queued >= max_per_nsid || total_queued >= MAX_TOTAL_POOLED_AUTH_TOKENS {
            return false;
        }
        self.queued
            .entry(nsid.to_string())
            .or_default()
            .push_back(entry);
        true
    }

    pub(crate) fn clear(&mut self) {
        self.queued.clear();
        self.in_flight.clear();
        self.generation = self.generation.wrapping_add(1);
    }

    pub(crate) fn queued_count(&mut self, nsid: &str, now: i64) -> usize {
        self.evict_expired(now, SERVICE_AUTH_TOKEN_MAX_AGE_MS);
        self.queued.get(nsid).map_or(0, VecDeque::len)
    }
}

pub(crate) struct CachedArchiveGateway {
    pub(crate) generation: u64,
    pub(crate) scope_key: String,
    pub(crate) device_id: String,
    pub(crate) gateway: std::sync::Arc<crate::wasm_archive::WebArchiveGateway>,
}

pub(crate) struct CachedMailboxSession {
    pub(crate) generation: u64,
    pub(crate) scope_key: String,
    pub(crate) device_id: String,
    pub(crate) session: catbird_mls::labyrinth::LabyrinthSession,
}

#[derive(Clone)]
pub(crate) struct CachedSpaceCredential {
    pub(crate) jwt: Zeroizing<String>,
    pub(crate) key_bytes: Zeroizing<[u8; 32]>,
    pub(crate) expires_at: u64,
}

pub(crate) type SpaceCredentialCacheKey = (String, String, bool);

#[derive(Clone)]
pub(crate) struct CachedPdsDeviceKeys {
    pub(crate) pairs: Vec<(String, Vec<u8>)>,
    pub(crate) verified_at_ms: i64,
}

#[derive(Clone, Default)]
pub(crate) struct CachedGroupPartridgeFloors {
    pub(crate) by_root_did:
        HashMap<String, Result<catbird_mls::client::PartridgeEpochFloorExt, String>>,
}

/// Only rooms currently being read or awaited need a lock. HTTP views of this client share it.
#[derive(Clone, Default)]
pub(crate) struct RoomSyncLocks(
    Rc<RefCell<HashMap<String, std::sync::Weak<futures_util::lock::Mutex<()>>>>>,
);

impl RoomSyncLocks {
    pub(crate) fn acquire(&self, cid: &str) -> futures_util::lock::OwnedMutexLockFuture<()> {
        let mut rooms = self.0.borrow_mut();
        rooms.retain(|_, lock| lock.strong_count() != 0);
        let slot = rooms.entry(cid.to_ascii_lowercase()).or_default();
        let lock = slot.upgrade().unwrap_or_else(|| {
            let lock = std::sync::Arc::new(futures_util::lock::Mutex::new(()));
            *slot = std::sync::Arc::downgrade(&lock);
            lock
        });
        lock.lock_owned()
    }
}

type VerifiedDevicePairs = Vec<(String, Vec<u8>)>;

pub(crate) struct InFlightDidVerify {
    lock: std::sync::Arc<futures_util::lock::Mutex<()>>,
    persist: bool,
    force_did_refresh: bool,
    pairs: Rc<RefCell<Option<VerifiedDevicePairs>>>,
}

pub(crate) struct DidVerifyLeader {
    map: Rc<RefCell<HashMap<String, Rc<InFlightDidVerify>>>>,
    key: String,
    slot: Rc<InFlightDidVerify>,
    _guard: futures_util::lock::OwnedMutexGuard<()>,
}

impl DidVerifyLeader {
    pub(crate) fn publish_pairs(&self, pairs: &VerifiedDevicePairs) {
        if !pairs.is_empty() {
            *self.slot.pairs.borrow_mut() = Some(pairs.clone());
        }
    }
}

impl Drop for DidVerifyLeader {
    fn drop(&mut self) {
        let mut map = self.map.borrow_mut();
        if map
            .get(&self.key)
            .is_some_and(|existing| Rc::ptr_eq(existing, &self.slot))
        {
            map.remove(&self.key);
        }
    }
}

pub(crate) enum DidVerifyTurn {
    Leader(DidVerifyLeader),
    Wait {
        lock: futures_util::lock::OwnedMutexLockFuture<()>,
        shared_pairs: Option<Rc<RefCell<Option<VerifiedDevicePairs>>>>,
    },
}

/// Per-DID single-flight coalescer for live PDS device-key verification passes.
/// Concurrent callers for the same DID share an in-flight live fetch; once that fetch finishes,
/// its slot is removed on drop so subsequent fresh verifications always query the PDS live.
/// Drops all `RefCell` borrows before returning any lock future so borrows are never held across `.await`.
#[derive(Clone, Default)]
pub(crate) struct DidVerifyLocks(Rc<RefCell<HashMap<String, Rc<InFlightDidVerify>>>>);

impl DidVerifyLocks {
    pub(crate) fn begin_or_join(
        &self,
        did: &str,
        persist: bool,
        force_did_refresh: bool,
    ) -> DidVerifyTurn {
        let key = did.to_ascii_lowercase();
        let mut dids = self.0.borrow_mut();
        if let Some(existing) = dids.get(&key).cloned() {
            let compatible = (!persist || existing.persist)
                && (!force_did_refresh || existing.force_did_refresh);
            let shared_pairs = compatible.then(|| Rc::clone(&existing.pairs));
            let lock = existing.lock.clone().lock_owned();
            return DidVerifyTurn::Wait { lock, shared_pairs };
        }
        let lock = std::sync::Arc::new(futures_util::lock::Mutex::new(()));
        let guard = lock
            .clone()
            .try_lock_owned()
            .expect("fresh per-DID verify mutex must lock immediately");
        let slot = Rc::new(InFlightDidVerify {
            lock,
            persist,
            force_did_refresh,
            pairs: Rc::new(RefCell::new(None)),
        });
        dids.insert(key.clone(), Rc::clone(&slot));
        DidVerifyTurn::Leader(DidVerifyLeader {
            map: Rc::clone(&self.0),
            key,
            slot,
            _guard: guard,
        })
    }
}

/// Unified browser WASM MLS client backed by per-account `catbird-mls/<did_hash>.db` on OPFS (`sqlite3mc` ChaCha20).
#[wasm_bindgen]
pub struct WasmMlsClient {
    pub(crate) account_did: String,
    pub(crate) account_did_hash: String,
    pub(crate) device_id: String,
    pub(crate) home_ds_did: String,
    pub(crate) home_ds_endpoint: String,
    pub(crate) pds_endpoint: String,
    pub(crate) auth_token: RefCell<Option<Zeroizing<String>>>,
    pub(crate) petrel_auth: RefCell<Option<Rc<crate::wasm_auth::WasmAuthInner>>>,
    pub(crate) http: reqwest::Client,
    pub(crate) db: Option<WasmAccountDb<Rc<SqliteConn>>>,
    pub(crate) pending_otc_initiator: RefCell<Option<PendingOtcInitiator>>,
    pub(crate) pending_otc_offer_digits: RefCell<Option<Zeroizing<String>>>,
    pub(crate) room_sync: RoomSyncLocks,
    pub(crate) did_verify_locks: DidVerifyLocks,
    pub(crate) archive_flush: Rc<futures_util::lock::Mutex<()>>,
    /// Held while recovery methods change, so that a replacement code reaches whoever asked for
    /// it. Taken after `archive_flush` only with `try_lock`: its holders may flush.
    pub(crate) recovery_changes: Rc<futures_util::lock::Mutex<()>>,
    pub(crate) epoch_roster_cache: RefCell<HashMap<(Vec<u8>, i64), CachedEpochRoster>>,
    pub(crate) peer_floor_cache: Rc<RefCell<HashMap<(Vec<u8>, i64), CachedGroupPartridgeFloors>>>,
    pub(crate) peer_floor_group_loads: Rc<std::cell::Cell<u64>>,
    pub(crate) last_read_states:
        RefCell<HashMap<String, catbird_mls::client::MailboxReadStateRecord>>,
    pub(crate) service_auth_pool: Rc<RefCell<ServiceAuthTokenPool>>,
    pub(crate) space_credential_cache:
        Rc<RefCell<HashMap<SpaceCredentialCacheKey, CachedSpaceCredential>>>,
    pub(crate) pds_device_key_cache: Rc<RefCell<HashMap<String, CachedPdsDeviceKeys>>>,
    pub(crate) archive_gateway_generation: Rc<std::cell::Cell<u64>>,
    pub(crate) archive_gateway: Rc<RefCell<Option<CachedArchiveGateway>>>,
    pub(crate) mailbox_session: Rc<futures_util::lock::Mutex<Option<CachedMailboxSession>>>,
    pub(crate) platform_change_observer: Rc<RefCell<Option<js_sys::Function>>>,
    pub(crate) reported_unrecognized_own_devices: Rc<RefCell<BTreeSet<String>>>,
    pub(crate) local_state_was_reset: bool,
    pub(crate) pending_erasure_db_path: Option<String>,
}

#[wasm_bindgen]
impl WasmMlsClient {
    /// Open or create `catbird-mls/<did_hash>.db` inside the Dedicated Worker's OPFS SAH pool (`I8`).
    #[wasm_bindgen(constructor)]
    pub fn open(
        account_did: String,
        device_id: String,
        home_ds_did: String,
        home_ds_endpoint: String,
        pds_endpoint: String,
        db_key_hex: String,
    ) -> Result<WasmMlsClient, JsValue> {
        let normalized_did = normalize_account_did(&account_did).map_err(mls_to_js_err)?;
        let did_hash = account_did_hash_hex(&normalized_did).map_err(mls_to_js_err)?;
        let db_path = format!("catbird-mls/{did_hash}.db");
        Self::open_with_db_path(
            account_did,
            device_id,
            home_ds_did,
            home_ds_endpoint,
            pds_endpoint,
            db_key_hex,
            &db_path,
        )
    }

    /// Initialize persistent OPFS storage (`multipleciphers-opfs-sahpool`) in this Dedicated Worker
    /// before opening `catbird-mls/<did_hash>.db` (`I8`).
    #[wasm_bindgen(js_name = openAsync)]
    pub async fn open_async(
        account_did: String,
        device_id: String,
        home_ds_did: String,
        home_ds_endpoint: String,
        pds_endpoint: String,
        db_key_hex: String,
    ) -> Result<WasmMlsClient, JsValue> {
        SqliteConn::initialize_opfs().await.map_err(|e| {
            JsValue::from_str(&format!("Persistent encrypted storage unavailable: {e}"))
        })?;
        let client = Self::open(
            account_did,
            device_id,
            home_ds_did,
            home_ds_endpoint,
            pds_endpoint,
            db_key_hex,
        )?;
        client.ensure_legacy_credential_idb_purged_once().await;
        Ok(client)
    }

    /// Best-effort deletion of legacy pre-SQLite `*-credentials` IndexedDB stores (`acf_0664d674`).
    #[wasm_bindgen(js_name = purgeLegacyCredentialDatabases)]
    pub async fn purge_legacy_credential_databases(prefix: Option<String>) {
        purge_legacy_credential_idb_best_effort(prefix.as_deref()).await;
    }

    /// Delete the closed per-account OPFS database (`catbird-mls/<did_hash>.db`) so the host app
    /// can perform a clean-slate reset after detecting an unsupported pre-cutover generation
    /// (for example, a pre-`2026-12-pq0010` / `0x004D` database).
    #[wasm_bindgen(js_name = resetLocalDatabase)]
    pub async fn reset_local_database(account_did: String) -> Result<(), JsValue> {
        let normalized_did = normalize_account_did(&account_did).map_err(mls_to_js_err)?;
        let did_hash = account_did_hash_hex(&normalized_did).map_err(mls_to_js_err)?;
        let db_path = format!("catbird-mls/{did_hash}.db");
        SqliteConn::initialize_opfs().await.map_err(|e| {
            JsValue::from_str(&format!("Persistent encrypted storage unavailable: {e}"))
        })?;
        SqliteConn::delete_opfs_database(&db_path).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Returns `true` when opening this client detected and automatically wiped an unsupported
    /// pre-cutover OPFS database (e.g. a pre-`2026-12-pq0010` / `0x004D` database), signaling
    /// the host app to rotate browser device state and re-enroll cleanly.
    #[wasm_bindgen(js_name = localStateWasReset)]
    pub fn local_state_was_reset(&self) -> bool {
        self.local_state_was_reset
    }

    fn require_db(&self) -> Result<&WasmAccountDb<Rc<SqliteConn>>, JsValue> {
        self.db
            .as_ref()
            .ok_or_else(|| JsValue::from_str("WasmMlsClient handle is closed"))
    }

    fn clear_in_memory_session_state(&self) {
        *self.auth_token.borrow_mut() = None;
        *self.petrel_auth.borrow_mut() = None;
        self.service_auth_pool.borrow_mut().clear();
        self.space_credential_cache.borrow_mut().clear();
        self.pds_device_key_cache.borrow_mut().clear();
        self.invalidate_archive_gateway();
        *self.platform_change_observer.borrow_mut() = None;
        self.reported_unrecognized_own_devices.borrow_mut().clear();
        crate::sync_public_api_state(&self.home_ds_endpoint, &self.home_ds_did, None);
        crate::sync_public_api_petrel_auth(&self.home_ds_endpoint, &self.home_ds_did, None);
        *self.pending_otc_initiator.borrow_mut() = None;
        *self.pending_otc_offer_digits.borrow_mut() = None;
        self.epoch_roster_cache.borrow_mut().clear();
        self.peer_floor_cache.borrow_mut().clear();
        self.last_read_states.borrow_mut().clear();
    }

    fn wipe_and_close_local_storage(&mut self) -> Result<(), MLSError> {
        self.clear_in_memory_session_state();
        if let Some(db) = self.db.take() {
            let db_path = db.backend().db_path().to_owned();
            // `SqliteConn::wipe_all_tables` opens its own `BEGIN IMMEDIATE` transaction; calling it
            // inside `db.write_tx` previously caused a nested-transaction failure that `let _ =`
            // silently swallowed (`acf_f2dac9ee`).
            let wipe_res = db.backend().wipe_all_tables();
            drop(db);
            let delete_res = SqliteConn::delete_opfs_database(&db_path);
            let mut failures = Vec::new();
            if let Err(err) = wipe_res {
                failures.push(format!("wipe_all_tables: {err}"));
            }
            if let Err(err) = delete_res {
                failures.push(format!("delete_opfs_database: {err}"));
            }
            if !failures.is_empty() {
                self.pending_erasure_db_path = Some(db_path);
                return Err(MLSError::InvalidState(format!(
                    "LocalErasureIncomplete: {}",
                    failures.join("; ")
                )));
            }
            self.pending_erasure_db_path = None;
        } else if let Some(db_path) = self.pending_erasure_db_path.clone() {
            SqliteConn::delete_opfs_database(&db_path).map_err(|err| {
                MLSError::InvalidState(format!(
                    "LocalErasureIncomplete: delete_opfs_database: {err}"
                ))
            })?;
            self.pending_erasure_db_path = None;
        }
        Ok(())
    }

    /// Inject or refresh the legacy bearer session token for live XRPC dispatches.
    #[wasm_bindgen(js_name = setAuthToken)]
    pub fn set_auth_token(&self, token: Option<String>) {
        let cleaned = token.map(Zeroizing::new).filter(|s| !s.trim().is_empty());
        let changed = self.auth_token.borrow().as_deref() != cleaned.as_deref();
        if changed || cleaned.is_none() {
            self.service_auth_pool.borrow_mut().clear();
            self.space_credential_cache.borrow_mut().clear();
            self.invalidate_archive_gateway();
        }
        if cleaned.is_none() {
            self.last_read_states.borrow_mut().clear();
        }
        crate::sync_public_api_state(
            &self.home_ds_endpoint,
            &self.home_ds_did,
            cleaned.as_deref().map(String::as_str),
        );
        *self.auth_token.borrow_mut() = cleaned;
    }

    /// Attach Petrel's direct DPoP-bound OAuth session for PDS XRPC and service auth.
    #[wasm_bindgen(js_name = setPetrelAuth)]
    pub fn set_petrel_auth(&self, auth: Option<crate::wasm_auth::WasmAuthClient>) {
        let inner = auth.map(|a| Rc::clone(&a.inner));
        self.service_auth_pool.borrow_mut().clear();
        self.space_credential_cache.borrow_mut().clear();
        self.invalidate_archive_gateway();
        if inner.is_none() {
            self.last_read_states.borrow_mut().clear();
        }
        crate::sync_public_api_petrel_auth(
            &self.home_ds_endpoint,
            &self.home_ds_did,
            inner
                .as_ref()
                .map(|a| (self.account_did.clone(), Rc::clone(a))),
        );
        *self.petrel_auth.borrow_mut() = inner;
    }

    /// Attach Petrel's direct DPoP-bound OAuth session by reference (without consuming the JS handle).
    #[wasm_bindgen(js_name = bindPetrelAuth)]
    pub fn bind_petrel_auth(&self, auth: &crate::wasm_auth::WasmAuthClient) {
        let same = self
            .petrel_auth
            .borrow()
            .as_ref()
            .is_some_and(|cur| Rc::ptr_eq(cur, &auth.inner));
        self.service_auth_pool.borrow_mut().clear();
        self.space_credential_cache.borrow_mut().clear();
        self.invalidate_archive_gateway();
        crate::sync_public_api_petrel_auth(
            &self.home_ds_endpoint,
            &self.home_ds_did,
            Some((self.account_did.clone(), Rc::clone(&auth.inner))),
        );
        if same {
            return;
        }
        *self.petrel_auth.borrow_mut() = Some(Rc::clone(&auth.inner));
    }

    #[wasm_bindgen(js_name = clearPetrelAuth)]
    pub fn clear_petrel_auth(&self) {
        *self.petrel_auth.borrow_mut() = None;
        self.service_auth_pool.borrow_mut().clear();
        self.space_credential_cache.borrow_mut().clear();
        self.invalidate_archive_gateway();
        self.last_read_states.borrow_mut().clear();
        crate::sync_public_api_petrel_auth(&self.home_ds_endpoint, &self.home_ds_did, None);
    }

    #[wasm_bindgen(js_name = accountDid)]
    pub fn account_did(&self) -> String {
        self.account_did.clone()
    }

    #[wasm_bindgen(js_name = accountDidHash)]
    pub fn account_did_hash(&self) -> String {
        self.account_did_hash.clone()
    }

    #[wasm_bindgen(js_name = deviceId)]
    pub fn device_id(&self) -> String {
        self.device_id.clone()
    }

    #[wasm_bindgen(js_name = homeDsDid)]
    pub fn home_ds_did(&self) -> String {
        self.home_ds_did.clone()
    }

    #[wasm_bindgen(js_name = homeDsEndpoint)]
    pub fn home_ds_endpoint(&self) -> String {
        self.home_ds_endpoint.clone()
    }

    #[wasm_bindgen(js_name = pdsEndpoint)]
    pub fn pds_endpoint(&self) -> String {
        self.pds_endpoint.clone()
    }

    /// Evaluate `I15` Spaces capability and Labyrinth OAuth scopes.
    #[wasm_bindgen(js_name = evaluateSpacesEligibility)]
    pub fn evaluate_spaces_eligibility_js(
        &self,
        pds_supports_spaces: bool,
        granted_scopes_js: JsValue,
    ) -> Result<JsValue, JsValue> {
        let granted_oauth_scopes: Vec<String> =
            serde_wasm_bindgen::from_value(granted_scopes_js)
                .map_err(|e| JsValue::from_str(&format!("invalid granted_scopes array: {e}")))?;
        let status = evaluate_spaces_eligibility(&SpacesEligibilityInput {
            account_did: self.account_did.clone(),
            pds_endpoint: self.pds_endpoint.clone(),
            pds_supports_spaces,
            granted_oauth_scopes,
        });
        to_js_val(&status)
    }

    /// Enroll this Web Worker device after enforcing `I15` Spaces gate, minting `0x0010`
    /// (`MLKEM768-X25519` / `AES-128-GCM`) KeyPackages (`C33` >= 35d direct-request + <= 30d recovery),
    /// publishing `ADR-009` `blue.catbird.chat.device` + `blue.catbird.chat.declaration` + `mls-ds`
    /// `enrollDevice` outside `WasmAccountDb::write_tx` (`I6`), and initializing Labyrinth (`D4`).
    #[wasm_bindgen(js_name = enrollDevice)]
    pub async fn enroll_device(
        &self,
        pds_supports_spaces: bool,
        granted_scopes_js: JsValue,
    ) -> Result<JsValue, JsValue> {
        let granted_oauth_scopes: Vec<String> =
            serde_wasm_bindgen::from_value(granted_scopes_js)
                .map_err(|e| JsValue::from_str(&format!("invalid granted_scopes array: {e}")))?;
        let eligibility = evaluate_spaces_eligibility(&SpacesEligibilityInput {
            account_did: self.account_did.clone(),
            pds_endpoint: self.pds_endpoint.clone(),
            pds_supports_spaces,
            granted_oauth_scopes,
        });
        if !eligibility.eligible {
            return Err(JsValue::from_str(&format!(
                "Spaces-required gate blocked enrollment: {}",
                eligibility.user_message
            )));
        }

        let db = self.require_db()?;
        let canonical_device_uuid = uuid_v4(&self.device_id)
            .ok_or_else(|| JsValue::from_str("device_id must be a UUIDv4"))?;
        let canonical_device_id = canonical_device_uuid.hyphenated().to_string();
        let cred_identity = format!("{}#{canonical_device_id}", self.account_did);
        if db
            .backend()
            .get_account_meta("auth_generation")
            .map_err(mls_to_js_err)?
            .is_some()
        {
            let bound_device = db
                .backend()
                .get_account_meta("enrolled_device_id")
                .map_err(mls_to_js_err)?;
            let matches_device =
                |candidate: &str| uuid_v4(candidate).as_ref() == Some(&canonical_device_uuid);
            let device_matches = if let Some(bound) = bound_device {
                matches_device(&bound)
            } else {
                db.backend()
                    .get_labyrinth_state("status_json")
                    .map_err(mls_to_js_err)?
                    .and_then(|raw| serde_json::from_slice::<LabyrinthBackupStatus>(&raw).ok())
                    .is_some_and(|status| {
                        status
                            .active_device_ids
                            .iter()
                            .any(|device| matches_device(device))
                    })
            };
            let signer_raw = db
                .backend()
                .get_labyrinth_state("device_signer_json")
                .map_err(mls_to_js_err)?
                .ok_or_else(|| JsValue::from_str("Enrollment signer binding is missing"))?;
            let bound_signer: SignatureKeyPair = serde_json::from_slice(&signer_raw)
                .map_err(|e| JsValue::from_str(&format!("deserialize device signer: {e}")))?;
            let key_matches = db
                .backend()
                .get_account_meta("enrolled_signer_key_id")
                .map_err(mls_to_js_err)?
                .is_none_or(|key| key == derive_key_id(bound_signer.public()));
            if !device_matches || !key_matches {
                return Err(JsValue::from_str(
                    "Enrollment device identity does not match the retained signer",
                ));
            }
        }

        let now_s = now_secs();
        let dr_lifetime_secs = DIRECT_REQUEST_KP_MIN_LIFETIME_SECS + 86_400 * 5;
        validate_direct_request_key_package_lifetime(now_s, now_s + dr_lifetime_secs)
            .map_err(mls_to_js_err)?;
        let dr_lifetime = Lifetime::new(dr_lifetime_secs);
        let rec_lifetime = Lifetime::new(RECOVERY_KP_MAX_LIFETIME_SECS - 3_600);

        let mailbox_uri = personal_mailbox_space_uri(&self.account_did);
        let ts = now_ms();

        let (signer, dr_kp_bytes, rec_kp_bytes) = db
            .write_tx(|tx| {
                let signer = match tx.get_labyrinth_state("device_signer_json")? {
                    Some(raw) => serde_json::from_slice::<SignatureKeyPair>(&raw).map_err(|e| {
                        MLSError::Internal(format!("deserialize device_signer_json: {e}"))
                    })?,
                    None => SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
                        .map_err(|e| MLSError::Internal(format!("SignatureKeyPair::new: {e:?}")))?,
                };
                let provider =
                    OpenMlsKvProvider::new(catbird_mls::storage::OpenMlsKvStorage::new(tx))?;
                signer
                    .store(provider.storage())
                    .map_err(|e| MLSError::Internal(format!("store signer: {e:?}")))?;
                let cred_with_key = CredentialWithKey {
                    credential: BasicCredential::new(cred_identity.as_bytes().to_vec()).into(),
                    signature_key: signer.public().into(),
                };
                let floor = self.own_partridge_floor()?;
                let dr_bundle = catbird_mls::client::apply_partridge_leaf_ext_to_kp_builder(
                    KeyPackage::builder(),
                    floor.as_ref(),
                )?
                .key_package_lifetime(dr_lifetime)
                .build(CIPHERSUITE, &provider, &signer, cred_with_key.clone())
                .map_err(|e| MLSError::Internal(format!("build dr kp: {e:?}")))?;
                let rec_bundle = catbird_mls::client::apply_partridge_leaf_ext_to_kp_builder(
                    KeyPackage::builder(),
                    floor.as_ref(),
                )?
                .key_package_lifetime(rec_lifetime)
                .build(CIPHERSUITE, &provider, &signer, cred_with_key)
                .map_err(|e| MLSError::Internal(format!("build rec kp: {e:?}")))?;

                let dr_bytes = dr_bundle
                    .key_package()
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("ser dr kp: {e:?}")))?;
                let rec_bytes = rec_bundle
                    .key_package()
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("ser rec kp: {e:?}")))?;

                let signer_json = serde_json::to_vec(&signer)
                    .map_err(|e| MLSError::Internal(format!("ser signer: {e}")))?;
                tx.put_labyrinth_state("device_signer_json", &signer_json, ts)?;

                if tx.get_labyrinth_state("status_json")?.is_none() {
                    let status = LabyrinthBackupStatus {
                        backup_enabled: true,
                        archive_established: false,
                        mailbox_space_uri: mailbox_uri.clone(),
                        has_recovery_code: false,
                        has_passkey_prf: false,
                        recovery_needs_attention: false,
                        recovery_generation: 0,
                        epoch_seq: 1,
                        active_device_ids: vec![canonical_device_id.clone()],
                        recovery_method_stale: false,
                        rotation_exclusions: Vec::new(),
                        pending_directory_epoch: None,
                        directory_publication_stalled: false,
                        directory_publication_retry_count: 0,
                        directory_publication_error: None,
                    };
                    tx.put_labyrinth_state(
                        "status_json",
                        &serde_json::to_vec(&status)
                            .map_err(|e| MLSError::Internal(e.to_string()))?,
                        ts,
                    )?;
                }
                Ok((signer, dr_bytes, rec_bytes))
            })
            .map_err(mls_to_js_err)?;
        let pub_key = signer.public().to_vec();

        if let Some((session_token, canonical_dev_id)) = self.live_session() {
            self.enroll_device_live(&session_token, &canonical_dev_id, &signer)
                .await
                .map_err(mls_to_js_err)?;
        }

        let receipt = EnrollmentReceipt {
            account_did: self.account_did.clone(),
            account_did_hash: self.account_did_hash.clone(),
            device_id: canonical_device_id,
            signature_public_key: pub_key,
            direct_request_kp_bytes: dr_kp_bytes,
            recovery_kp_bytes: rec_kp_bytes,
            mailbox_space_uri: mailbox_uri,
            labyrinth_backup_enabled: true,
        };
        to_js_val(&receipt)
    }

    #[wasm_bindgen(js_name = isDevicePendingApproval)]
    pub fn is_device_pending_approval(&self) -> Result<bool, JsValue> {
        self.is_device_pending_approval_impl()
            .map_err(mls_to_js_err)
    }

    /// `true` while `mls-ds` holds this device but its PDS records are not written yet: call
    /// `enrollDevice` again (now or after a reload) until it clears.
    #[wasm_bindgen(js_name = isDeviceRecordPending)]
    pub fn is_device_record_pending(&self) -> Result<bool, JsValue> {
        self.is_device_record_pending_impl().map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = approveDevice)]
    pub async fn approve_device(&self, target_device_id: String) -> Result<(), JsValue> {
        self.pds_device_key_cache
            .borrow_mut()
            .remove(&self.account_did);
        let res = self
            .approve_device_impl(&target_device_id)
            .await
            .map_err(mls_to_js_err);
        self.pds_device_key_cache
            .borrow_mut()
            .remove(&self.account_did);
        res
    }

    #[wasm_bindgen(js_name = approveDeviceWithKey)]
    pub async fn approve_device_with_key(
        &self,
        target_device_id: String,
        target_signature_public_key: &[u8],
        target_auth_generation: i64,
    ) -> Result<(), JsValue> {
        self.pds_device_key_cache
            .borrow_mut()
            .remove(&self.account_did);
        let res = self
            .approve_device_with_key_impl(
                &target_device_id,
                target_signature_public_key,
                target_auth_generation,
            )
            .await
            .map_err(mls_to_js_err);
        self.pds_device_key_cache
            .borrow_mut()
            .remove(&self.account_did);
        res
    }

    #[wasm_bindgen(js_name = signSiblingLeafApproval)]
    pub fn sign_sibling_leaf_approval(
        &self,
        target_device_id: String,
        target_signature_public_key: &[u8],
        target_auth_generation: i64,
    ) -> Result<String, JsValue> {
        self.sign_sibling_leaf_approval_impl(
            &target_device_id,
            target_signature_public_key,
            target_auth_generation,
        )
        .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = issuedSiblingLeafApproval)]
    pub fn issued_sibling_leaf_approval(
        &self,
        target_device_id: String,
    ) -> Result<Option<String>, JsValue> {
        self.issued_sibling_leaf_approval_impl(&target_device_id)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = storeOwnAdmissionProof)]
    pub fn store_own_admission_proof(&self, proof_json: String) -> Result<(), JsValue> {
        self.store_own_admission_proof_impl(&proof_json)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = listDevices)]
    pub async fn list_devices(&self) -> Result<JsValue, JsValue> {
        let devices = self.list_devices_impl().await.map_err(mls_to_js_err)?;
        to_js_val(&devices)
    }

    #[wasm_bindgen(js_name = revokeDevice)]
    pub async fn revoke_device(&self, target_device_id: String) -> Result<JsValue, JsValue> {
        self.pds_device_key_cache
            .borrow_mut()
            .remove(&self.account_did);
        let report = self
            .revoke_device_impl(&target_device_id)
            .await
            .map_err(mls_to_js_err)?;
        self.pds_device_key_cache
            .borrow_mut()
            .remove(&self.account_did);
        to_js_val(&report)
    }

    #[wasm_bindgen(js_name = retireCurrentDevice)]
    pub async fn retire_current_device(&mut self) -> Result<(), JsValue> {
        if self.db.is_some() {
            self.retire_current_device_pre_wipe()
                .await
                .map_err(mls_to_js_err)?;
        }
        self.wipe_and_close_local_storage().map_err(mls_to_js_err)
    }

    /// Fail-closed `D-3` account deletion: purges `OwnerMailbox`, `mailboxKeys` PDS records,
    /// `mls-ds` `deleteAccountData`, and owned conversation Space records BEFORE wiping local OPFS.
    #[wasm_bindgen(js_name = deleteAccountData)]
    pub async fn delete_account_data(&mut self) -> Result<(), JsValue> {
        if self.db.is_some() {
            self.delete_account_data_remote_impl()
                .await
                .map_err(mls_to_js_err)?;
        }
        self.wipe_and_close_local_storage().map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = replenishKeyPackages)]
    pub async fn replenish_key_packages(&self, count: u32) -> Result<u32, JsValue> {
        self.replenish_key_packages_impl(count)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = listConversations)]
    pub fn list_conversations(
        &self,
        before_updated_ms: Option<i64>,
        limit: u32,
    ) -> Result<JsValue, JsValue> {
        let rows = self
            .require_db()?
            .backend()
            .list_conversations(before_updated_ms, limit as usize)
            .map_err(mls_to_js_err)?;
        to_js_val(&rows)
    }

    /// Batched sidebar projection returning plain structured-clone-ready objects (`f64` timestamps,
    /// hex `group_id`, cached epoch member DIDs, group metadata, and latest message) in a single
    /// WASM call instead of `1 + 3*N` boundary crossings and OpenMLS group deserializations.
    #[wasm_bindgen(js_name = listConversationsDetailed)]
    pub fn list_conversations_detailed(
        &self,
        before_updated_ms: Option<i64>,
        limit: u32,
    ) -> Result<JsValue, JsValue> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct DetailedConversationView {
            conversation_id: String,
            group_id_hex: String,
            title: Option<String>,
            unread_count: u32,
            updated_at_ms: f64,
            members: Vec<String>,
            has_metadata: bool,
            meta_title: Option<String>,
            meta_description: Option<String>,
            last_message_plaintext_json: Option<String>,
            last_message_created_at_ms: Option<f64>,
        }

        let db = self.require_db()?;
        let backend = db.backend();
        let rows = backend
            .list_conversations(before_updated_ms, limit as usize)
            .map_err(mls_to_js_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let mut members = self
                .cached_epoch_roster(&row.group_id, row.epoch)
                .map(|r| r.member_dids)
                .unwrap_or_default();
            let meta = backend
                .get_group_metadata(&row.conversation_id)
                .ok()
                .flatten();
            let recent_msgs = backend
                .list_messages(
                    &row.conversation_id,
                    None,
                    if members.is_empty() { 50 } else { 1 },
                )
                .unwrap_or_default();
            if members.is_empty() && !recent_msgs.is_empty() {
                let mut seen = BTreeSet::new();
                for msg in &recent_msgs {
                    let sender = msg.sender_did.trim();
                    if !sender.is_empty() && seen.insert(sender.to_owned()) {
                        members.push(sender.to_owned());
                    }
                }
                if !self.account_did.is_empty() && seen.insert(self.account_did.clone()) {
                    members.push(self.account_did.clone());
                }
            }
            // `backend.list_messages` orders `seq DESC` (newest first); `.next()` selects the newest row
            // even when `limit == 50` on group-less/restored conversations.
            let last_msg = recent_msgs.into_iter().next();
            let has_metadata = meta.is_some();
            let meta_title = meta.as_ref().and_then(|m| m.title.clone());
            let meta_description = meta.and_then(|m| m.description);
            out.push(DetailedConversationView {
                conversation_id: row.conversation_id,
                group_id_hex: hex::encode(&row.group_id),
                title: row.title,
                unread_count: row.unread_count.max(0) as u32,
                updated_at_ms: row.updated_at_ms as f64,
                members,
                has_metadata,
                meta_title,
                meta_description,
                last_message_plaintext_json: last_msg.as_ref().map(|m| m.plaintext_json.clone()),
                last_message_created_at_ms: last_msg.map(|m| m.created_at_ms as f64),
            });
        }
        to_js_val(&out)
    }

    #[wasm_bindgen(js_name = listMessages)]
    pub fn list_messages(
        &self,
        conversation_id: String,
        before_seq: Option<i64>,
        limit: u32,
    ) -> Result<JsValue, JsValue> {
        let rows = self
            .require_db()?
            .backend()
            .list_messages(&conversation_id, before_seq, limit as usize)
            .map_err(mls_to_js_err)?;
        to_js_val(&rows)
    }

    #[wasm_bindgen(js_name = listRequests)]
    pub fn list_requests(&self, consent_filter: Option<String>) -> Result<JsValue, JsValue> {
        let rows = self
            .require_db()?
            .backend()
            .list_requests(consent_filter.as_deref())
            .map_err(mls_to_js_err)?;
        to_js_val(&rows)
    }

    #[wasm_bindgen(js_name = listMembers)]
    pub fn list_members(&self, conversation_id: String) -> Result<JsValue, JsValue> {
        let members = self
            .list_members_impl(&conversation_id)
            .map_err(mls_to_js_err)?;
        to_js_val(&members)
    }

    #[wasm_bindgen(js_name = getGroupMetadata)]
    pub fn get_group_metadata(&self, conversation_id: String) -> Result<JsValue, JsValue> {
        let row = self
            .require_db()?
            .backend()
            .get_group_metadata(&conversation_id)
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = createGroup)]
    pub async fn create_group(
        &self,
        conversation_id: String,
        sequencer_did: String,
        member_dids_js: JsValue,
        title: Option<String>,
        description: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let member_dids: Vec<String> = if member_dids_js.is_null() || member_dids_js.is_undefined()
        {
            Vec::new()
        } else {
            serde_wasm_bindgen::from_value(member_dids_js)
                .map_err(|e| JsValue::from_str(&format!("invalid member_dids array: {e}")))?
        };
        let convo = self
            .create_group_impl(
                conversation_id,
                sequencer_did,
                member_dids,
                title,
                description,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&convo)
    }

    #[wasm_bindgen(js_name = addGroupMembers)]
    pub async fn add_group_members(
        &self,
        conversation_id: String,
        member_dids_js: JsValue,
    ) -> Result<JsValue, JsValue> {
        let member_dids: Vec<String> = serde_wasm_bindgen::from_value(member_dids_js)
            .map_err(|e| JsValue::from_str(&format!("invalid member_dids array: {e}")))?;
        let convo = self
            .add_group_members_impl(&conversation_id, member_dids)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&convo)
    }

    #[wasm_bindgen(js_name = sendMessage)]
    pub async fn send_message(
        &self,
        conversation_id: String,
        message_id: String,
        text: String,
    ) -> Result<JsValue, JsValue> {
        let row = self
            .send_message_impl(&conversation_id, &message_id, &text)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = sendReaction)]
    pub async fn send_reaction(
        &self,
        conversation_id: String,
        message_id: String,
        target_message_id: String,
        emoji: String,
        action: String,
    ) -> Result<JsValue, JsValue> {
        let row = self
            .send_reaction_impl(
                &conversation_id,
                &message_id,
                &target_message_id,
                &emoji,
                &action,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = sendEdit)]
    pub async fn send_edit(
        &self,
        conversation_id: String,
        message_id: String,
        target_message_id: String,
        replacement_text: String,
        target_seq: Option<u64>,
    ) -> Result<JsValue, JsValue> {
        let row = self
            .send_edit_impl(
                &conversation_id,
                &message_id,
                &target_message_id,
                target_seq,
                &replacement_text,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = sendTombstone)]
    pub async fn send_tombstone(
        &self,
        conversation_id: String,
        message_id: String,
        target_message_id: String,
        target_seq: Option<u64>,
    ) -> Result<JsValue, JsValue> {
        let row = self
            .send_tombstone_impl(
                &conversation_id,
                &message_id,
                &target_message_id,
                target_seq,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = deleteLocalMessage)]
    pub fn delete_local_message(
        &self,
        conversation_id: String,
        message_id: String,
    ) -> Result<(), JsValue> {
        self.delete_local_message_impl(&conversation_id, &message_id)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = sendTyping)]
    pub async fn send_typing(
        &self,
        conversation_id: String,
        is_typing: bool,
    ) -> Result<(), JsValue> {
        self.send_typing_impl(&conversation_id, is_typing)
            .await
            .map_err(mls_to_js_err)
    }

    /// Publish an MLS-authenticated policy change. The control message itself never enters
    /// history backup, while its sequenced setting applies to later messages. Any active
    /// member (including either peer in a direct conversation) may tighten backup to off;
    /// loosening backup to on requires a verified active admin in the stored roster.
    #[wasm_bindgen(js_name = setHistoryBackupEnabled)]
    pub async fn set_history_backup_enabled(
        &self,
        conversation_id: String,
        enabled: bool,
    ) -> Result<JsValue, JsValue> {
        let canonical_cid = uuid_v4(&conversation_id)
            .ok_or_else(|| {
                mls_to_js_err(MLSError::invalid_input("conversationId must be a UUIDv4"))
            })?
            .to_string();
        if enabled {
            let db = self.require_db_mls().map_err(mls_to_js_err)?;
            let roster = crate::wasm_client_sync::stored_roster(db.backend(), &canonical_cid)
                .map_err(mls_to_js_err)?;
            if !crate::security_policy::is_verified_active_admin(roster.as_ref(), &self.account_did)
            {
                let err = if roster.is_none() {
                    MLSError::RosterUnverified {
                        conversation_id: canonical_cid,
                    }
                } else {
                    MLSError::insufficient_permissions(format!(
                        "{} is not an active admin of {canonical_cid}",
                        self.account_did
                    ))
                };
                return Err(mls_to_js_err(err));
            }
        }
        let frame = serde_json::json!({
            "version": 1,
            "messageType": "system",
            "text": if enabled { "History backup turned on" } else { "History backup turned off" },
            "historyBackupChange": enabled,
            "backupPolicy": 1,
            "noBackup": true,
        });
        let row = self
            .send_message_impl(
                &canonical_cid,
                &uuid::Uuid::new_v4().to_string(),
                &frame.to_string(),
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = uploadConversationAttachment)]
    pub async fn upload_conversation_attachment(
        &self,
        conversation_id: String,
        plaintext: &[u8],
        mime_type: String,
    ) -> Result<JsValue, JsValue> {
        let uploaded = self
            .upload_conversation_attachment_impl(&conversation_id, plaintext, mime_type)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&uploaded)
    }

    #[wasm_bindgen(js_name = downloadConversationAttachment)]
    pub async fn download_conversation_attachment(
        &self,
        locator: String,
        symmetric_key: &[u8],
        iv: &[u8],
        expected_sha256: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, JsValue> {
        self.download_conversation_attachment_impl(
            &locator,
            symmetric_key,
            iv,
            expected_sha256.as_deref(),
        )
        .await
        .map_err(mls_to_js_err)
    }

    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = sendMediaAttachmentMessage)]
    pub async fn send_media_attachment_message(
        &self,
        conversation_id: String,
        message_id: String,
        text: String,
        uploaded_js: JsValue,
        width: Option<u32>,
        height: Option<u32>,
        alt_text: Option<String>,
        duration_ms: Option<u64>,
        waveform_js: JsValue,
        transcript: Option<String>,
        reply_js: Option<JsValue>,
    ) -> Result<JsValue, JsValue> {
        let uploaded: UploadedConversationAttachment = serde_wasm_bindgen::from_value(uploaded_js)
            .map_err(|e| JsValue::from_str(&format!("invalid uploaded attachment: {e}")))?;
        let waveform: Option<Vec<f32>> = if waveform_js.is_null() || waveform_js.is_undefined() {
            None
        } else {
            Some(
                serde_wasm_bindgen::from_value(waveform_js)
                    .map_err(|e| JsValue::from_str(&format!("invalid waveform array: {e}")))?,
            )
        };
        let reply: Option<serde_json::Value> = match reply_js {
            Some(val) if !val.is_null() && !val.is_undefined() => Some(
                serde_wasm_bindgen::from_value(val)
                    .map_err(|e| JsValue::from_str(&format!("invalid reply object: {e}")))?,
            ),
            _ => None,
        };
        let row = self
            .send_media_attachment_message_impl(
                &conversation_id,
                &message_id,
                &text,
                &uploaded,
                width,
                height,
                alt_text,
                duration_ms,
                waveform,
                transcript,
                reply,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = leaveConversation)]
    pub async fn leave_conversation(&self, conversation_id: String) -> Result<JsValue, JsValue> {
        let out = self
            .leave_conversation_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    #[wasm_bindgen(js_name = fulfillPendingGroupLeaves)]
    pub async fn fulfill_pending_group_leaves(&self) -> Result<u32, JsValue> {
        self.fulfill_pending_group_leaves_impl()
            .await
            .map_err(mls_to_js_err)
    }

    /// Enforce `D3` (`M-F01`) admin-only member removal derived strictly from the stored verified
    /// roster (`acf_5ce94929`; `_is_admin` is retained at the WASM boundary for ABI compatibility
    /// and ignored so JS callers cannot spoof admin privileges).
    #[wasm_bindgen(js_name = removeGroupMember)]
    pub async fn remove_group_member(
        &self,
        _is_admin: bool,
        conversation_id: String,
        target_did: String,
    ) -> Result<(), JsValue> {
        self.remove_group_member_impl(&conversation_id, &target_did)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = promoteMember)]
    pub async fn promote_member(
        &self,
        conversation_id: String,
        target_did: String,
    ) -> Result<(), JsValue> {
        self.promote_member_impl(&conversation_id, &target_did)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = demoteMember)]
    pub async fn demote_member(
        &self,
        conversation_id: String,
        target_did: String,
    ) -> Result<(), JsValue> {
        self.demote_member_impl(&conversation_id, &target_did)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = updateGroupMetadata)]
    pub async fn update_group_metadata(
        &self,
        conversation_id: String,
        title: String,
        description: String,
    ) -> Result<JsValue, JsValue> {
        let row = self
            .update_group_metadata_impl(&conversation_id, title, description)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = acceptDirectRequest)]
    pub async fn accept_direct_request(&self, request_id: String) -> Result<(), JsValue> {
        self.accept_direct_request_impl(&request_id)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = declineDirectRequest)]
    pub async fn decline_direct_request(&self, request_id: String) -> Result<(), JsValue> {
        self.decline_direct_request_impl(&request_id)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = flushLabyrinthQueue)]
    pub async fn flush_labyrinth_queue(&self) -> Result<u32, JsValue> {
        self.flush_labyrinth_queue_impl(None)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen]
    pub async fn sync(&self) -> Result<u32, JsValue> {
        self.sync_impl().await.map_err(mls_to_js_err)
    }

    /// Preserve a failed sync's inventory outcome for the foreground scheduler. A successful
    /// account read can be followed by a Welcome, control, archive, or individual room error.
    #[wasm_bindgen(js_name = syncForPoll)]
    pub async fn sync_for_poll(&self) -> Result<u32, JsValue> {
        let inventory_read = std::cell::Cell::new(false);
        self.sync_tracking_inventory_with_options(&inventory_read, false)
            .await
            .map_err(|failure| {
                let error = js_sys::Error::new(&failure.to_string());
                let _ = js_sys::Reflect::set(
                    &error,
                    &"inventoryRead".into(),
                    &inventory_read.get().into(),
                );
                JsValue::from(error)
            })
    }

    /// Poll signed entries for this device’s joined rooms without starting an account inventory.
    #[wasm_bindgen(js_name = syncJoinedConversations)]
    pub async fn sync_joined_conversations(&self) -> Result<u32, JsValue> {
        let Some((token, device)) = self.live_session() else {
            return Ok(0);
        };
        let (signer, _) = self
            .load_enrolled_signer_and_auth_gen()
            .map_err(mls_to_js_err)?;
        let (applied, failures) = self
            .sync_joined_entries(&token, &device, &signer)
            .await
            .map_err(mls_to_js_err)?;
        if failures.is_empty() {
            Ok(applied)
        } else {
            Err(mls_to_js_err(MLSError::SyncIncomplete {
                applied,
                failures,
            }))
        }
    }

    /// Fast active-conversation delta sync (`getEntries` + ack for `conversation_id` only),
    /// falling back to full `sync()` only when `conversation_id` is not yet locally imported.
    #[wasm_bindgen(js_name = syncConversation)]
    pub async fn sync_conversation(&self, conversation_id: String) -> Result<u32, JsValue> {
        self.sync_conversation_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)
    }

    /// Pre-warm a bounded 1-slot, single-use (`<40s` max age, never reused — `ENFORCE_JTI=true`
    /// compliant) `getServiceAuth(lxm="blue.catbird.chat.sendMessage")` token so the next live
    /// `sendMessage` executes in 1 WAN RTT instead of 2 WAN RTTs (`WP-4`).
    #[wasm_bindgen(js_name = warmSendServiceAuth)]
    pub async fn warm_send_service_auth(&self) -> Result<bool, JsValue> {
        self.warm_send_service_auth_impl()
            .await
            .map_err(mls_to_js_err)
    }

    /// Consume a live `subscribeEvents` frame (`WP-1`): when `messageAvailableEvent` carries an
    /// inline `#applicationEntry` (`<= 32 KiB`) at `local_synced_seq + 1`, verifies the outer
    /// `CATBIRD-CHAT-MESSAGE\0` Ed25519 signature + `I13` sequencer receipt and decrypts/persists
    /// in **0 HTTP RTTs** (falling back to `getEntries` on sequence gap or omitted entry).
    #[wasm_bindgen(js_name = ingestLiveEvent)]
    pub async fn ingest_live_event(&self, event_json: String) -> Result<JsValue, JsValue> {
        let out = self
            .ingest_live_event_impl(&event_json)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    /// Mint an account-scoped `blue.catbird.chat.getSubscriptionTicket` ticket for `subscribeEvents`.
    #[wasm_bindgen(js_name = prepareSubscriptionTicket)]
    pub async fn prepare_subscription_ticket(&self) -> Result<JsValue, JsValue> {
        let out = self
            .prepare_subscription_ticket_impl()
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    #[wasm_bindgen(js_name = acknowledgeEntriesUpTo)]
    pub async fn acknowledge_entries_up_to(
        &self,
        conversation_id: String,
        up_to_seq: i64,
    ) -> Result<(), JsValue> {
        self.acknowledge_entries_up_to_impl(&conversation_id, up_to_seq)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = labyrinthStatus)]
    pub fn labyrinth_status(&self) -> Result<JsValue, JsValue> {
        let raw_opt = self
            .require_db()?
            .backend()
            .get_labyrinth_state("status_json")
            .map_err(mls_to_js_err)?;
        let status = match raw_opt {
            Some(bytes) => serde_json::from_slice::<LabyrinthBackupStatus>(&bytes)
                .map_err(|e| JsValue::from_str(&e.to_string()))?,
            None => LabyrinthBackupStatus {
                backup_enabled: true,
                archive_established: false,
                mailbox_space_uri: personal_mailbox_space_uri(&self.account_did),
                has_recovery_code: false,
                has_passkey_prf: false,
                recovery_needs_attention: false,
                recovery_generation: 0,
                epoch_seq: 0,
                active_device_ids: vec![self.device_id.clone()],
                recovery_method_stale: false,
                rotation_exclusions: Vec::new(),
                pending_directory_epoch: None,
                directory_publication_stalled: false,
                directory_publication_retry_count: 0,
                directory_publication_error: None,
            },
        };
        to_js_val(&status)
    }

    #[wasm_bindgen(js_name = enableLabyrinthLive)]
    pub async fn enable_labyrinth_live(&self) -> Result<JsValue, JsValue> {
        let status = self
            .enable_labyrinth_live_impl()
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&status)
    }

    #[wasm_bindgen(js_name = createRecoveryCodeLive)]
    pub async fn create_recovery_code_live(&self) -> Result<String, JsValue> {
        self.create_recovery_code_live_impl()
            .await
            .map_err(mls_to_js_err)
    }
    #[wasm_bindgen(js_name = acknowledgeRecoveryAttention)]
    pub fn acknowledge_recovery_attention(&self) -> Result<JsValue, JsValue> {
        let status = self
            .acknowledge_recovery_attention_impl()
            .map_err(mls_to_js_err)?;
        to_js_val(&status)
    }

    #[wasm_bindgen(js_name = restoreWithRecoveryCodeLive)]
    pub async fn restore_with_recovery_code_live(&self, code: String) -> Result<JsValue, JsValue> {
        let status = self
            .restore_with_recovery_code_live_impl(&code)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&status)
    }

    #[wasm_bindgen(js_name = registerPasskeyPrfLive)]
    pub async fn register_passkey_prf_live(
        &self,
        credential_id: &[u8],
        prf_output_32: &[u8],
        rp_id: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let status = self
            .register_passkey_prf_live_impl(credential_id, prf_output_32, rp_id.as_deref())
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&status)
    }

    #[wasm_bindgen(js_name = listPasskeyBundlesForRpId)]
    pub async fn list_passkey_bundles_for_rp_id(&self, rp_id: &str) -> Result<JsValue, JsValue> {
        let bundles = self
            .list_passkey_bundles_for_rp_id_impl(rp_id)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&bundles)
    }

    #[wasm_bindgen(js_name = restoreWithPasskeyPrf)]
    pub async fn restore_with_passkey_prf(
        &self,
        credential_id: &[u8],
        prf_output_32: &[u8],
    ) -> Result<JsValue, JsValue> {
        let status = self
            .restore_with_passkey_prf_impl(credential_id, prf_output_32)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&status)
    }

    #[wasm_bindgen(js_name = verifyAndReindexHistory)]
    pub async fn verify_and_reindex_history(
        &self,
        conversation_id: String,
    ) -> Result<u32, JsValue> {
        self.verify_and_reindex_history_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = restoreConversationFromOwnerMailbox)]
    pub async fn restore_conversation_from_owner_mailbox(
        &self,
        conversation_id: String,
    ) -> Result<u32, JsValue> {
        self.restore_conversation_from_owner_mailbox_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = restoreArchivedConversations)]
    pub async fn restore_archived_conversations(&self) -> Result<JsValue, JsValue> {
        let summary = self
            .restore_archived_conversations_impl()
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&summary)
    }

    #[wasm_bindgen(js_name = getReadState)]
    pub async fn get_read_state(&self, conversation_id: String) -> Result<JsValue, JsValue> {
        let out = self
            .get_read_state_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    #[wasm_bindgen(js_name = advanceReadState)]
    pub async fn advance_read_state(
        &self,
        conversation_id: String,
        candidate_seq: u64,
    ) -> Result<JsValue, JsValue> {
        let out = self
            .advance_read_state_impl(&conversation_id, candidate_seq)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    #[wasm_bindgen(js_name = listReadStates)]
    pub async fn list_read_states(&self) -> Result<JsValue, JsValue> {
        let out = self.list_read_states_impl().await.map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    #[wasm_bindgen(js_name = acknowledgeRecoveryGeneration)]
    pub fn acknowledge_recovery_generation(
        &self,
        expected_generation: u64,
    ) -> Result<JsValue, JsValue> {
        let status = self
            .acknowledge_recovery_generation_impl(expected_generation)
            .map_err(mls_to_js_err)?;
        to_js_val(&status)
    }

    #[wasm_bindgen(js_name = initiateOtcPairing)]
    pub async fn initiate_otc_pairing(&self) -> Result<JsValue, JsValue> {
        self.ensure_wasm_archive_ready_for_otc_offer()
            .await
            .map_err(mls_to_js_err)?;
        let offer = generate_otc_offer().map_err(mls_to_js_err)?;
        let ts = now_ms();
        let salt: [u8; 16] = random_array().map_err(mls_to_js_err)?;
        let mut hasher = Sha256::new();
        hasher.update(b"catbird.otc.offer.v1\0");
        hasher.update(salt);
        hasher.update(offer.six_digit_code.as_bytes());
        let code_digest_hex = hex::encode(hasher.finalize());
        let offer_state = serde_json::json!({
            "salt_hex": hex::encode(salt),
            "code_digest_hex": code_digest_hex,
            "expires_at_ms": ts.saturating_add(10 * 60 * 1000),
            "attempts": 0u64,
        });
        // P1 S6: never write plaintext `pending_otc_digits` to OPFS SQLite; store only the
        // salted SHA-256 digest and hold digits in volatile zeroizing memory.
        self.require_db()?
            .write_tx(|tx| {
                let _ = tx.delete_labyrinth_state_key("pending_otc_digits");
                tx.put_labyrinth_state(
                    "pending_otc_offer",
                    &serde_json::to_vec(&offer_state)
                        .map_err(|e| MLSError::Internal(e.to_string()))?,
                    ts,
                )
            })
            .map_err(mls_to_js_err)?;
        *self.pending_otc_offer_digits.borrow_mut() =
            Some(Zeroizing::new(offer.six_digit_code.clone()));
        to_js_val(&offer)
    }

    #[wasm_bindgen(js_name = startOtcPairing)]
    pub async fn start_otc_pairing(&self, six_digit_code: String) -> Result<JsValue, JsValue> {
        let initiated = self
            .start_otc_pairing_impl(&six_digit_code)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&initiated)
    }

    #[wasm_bindgen(js_name = startOtcPairingWithGeneratedCode)]
    pub async fn start_otc_pairing_with_generated_code(&self) -> Result<JsValue, JsValue> {
        let initiated = self
            .start_otc_pairing_with_generated_code_impl()
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&initiated)
    }

    #[wasm_bindgen(js_name = pollOtcPairing)]
    pub async fn poll_otc_pairing(&self, six_digit_code: String) -> Result<JsValue, JsValue> {
        let outcome = self
            .poll_otc_pairing_impl(&six_digit_code)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&outcome)
    }

    #[wasm_bindgen(js_name = listPendingOtcSessions)]
    pub async fn list_pending_otc_sessions(&self) -> Result<JsValue, JsValue> {
        let sessions = self
            .list_pending_otc_sessions_impl()
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&sessions)
    }

    #[wasm_bindgen(js_name = cancelOtcPairing)]
    pub fn cancel_otc_pairing(&self) -> Result<(), JsValue> {
        self.cancel_otc_pairing_impl().map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = respondOtcPairing)]
    pub async fn respond_otc_pairing(
        &self,
        session_id_hex: String,
        six_digit_code: Option<String>,
    ) -> Result<(), JsValue> {
        self.respond_otc_pairing_impl(&session_id_hex, six_digit_code.as_deref())
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = completeLiveOtcPairing)]
    pub async fn complete_live_otc_pairing(
        &self,
        six_digit_code: String,
    ) -> Result<JsValue, JsValue> {
        let completion = self
            .complete_live_otc_pairing_impl(&six_digit_code)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&completion)
    }

    #[wasm_bindgen(js_name = proposePeerRepin)]
    pub async fn propose_peer_repin(&self, peer_did: String) -> Result<JsValue, JsValue> {
        let proposal = self
            .propose_peer_repin_impl(&peer_did)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&proposal)
    }

    #[wasm_bindgen(js_name = repinPeer)]
    pub async fn repin_peer(&self, peer_did: String, confirmed_head: &[u8]) -> Result<(), JsValue> {
        self.repin_peer_impl(&peer_did, confirmed_head)
            .await
            .map_err(mls_to_js_err)
    }

    /// Register or clear the JS observer callback receiving desktop-compatible
    /// `PlatformChangeEvent` JSON payloads (`P0 S4`).
    #[wasm_bindgen(js_name = setPlatformChangeObserver)]
    pub fn set_platform_change_observer(&self, callback: Option<js_sys::Function>) {
        *self.platform_change_observer.borrow_mut() = callback;
    }

    /// Persist or clear the read-only firehose witness base URL in OPFS `account_meta` (`P0 S4`).
    #[wasm_bindgen(js_name = setWitnessEndpoint)]
    pub fn set_witness_endpoint(&self, endpoint: Option<String>) -> Result<(), JsValue> {
        let db = self.require_db()?;
        let cleaned = endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(catbird_mls::client::witness::validate_witness_endpoint)
            .transpose()
            .map_err(mls_to_js_err)?;
        let ts = now_ms();
        db.write_tx(|tx| match cleaned.as_deref() {
            Some(url) => tx.put_account_meta(
                catbird_mls::client::witness::WITNESS_ENDPOINT_META_KEY,
                url,
                ts,
            ),
            None => tx.delete_account_meta(catbird_mls::client::witness::WITNESS_ENDPOINT_META_KEY),
        })
        .map_err(mls_to_js_err)
    }

    /// Cross-check verified PDS `authorized_device_keys:{did}` from OPFS SQLite against the
    /// configured firehose witness snapshot (`P0 S4` / `Y-6`).
    ///
    /// Fails safely with `witness_available: false` whenever the witness endpoint is unset,
    /// invalid, unreachable, returns a non-OK HTTP status, or returns malformed JSON.
    #[wasm_bindgen(js_name = crossCheckWitness)]
    pub async fn cross_check_witness(
        &self,
        target_did: Option<String>,
        endpoint_override: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let report = self
            .cross_check_witness_impl(target_did.as_deref(), endpoint_override.as_deref())
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&report)
    }

    #[wasm_bindgen(js_name = revokeLabyrinthDevice)]
    pub async fn revoke_labyrinth_device(
        &self,
        target_device_id: String,
    ) -> Result<JsValue, JsValue> {
        let outcome = self
            .revoke_labyrinth_device_impl(&target_device_id)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&outcome)
    }

    #[wasm_bindgen]
    pub fn close(&mut self) {
        self.clear_in_memory_session_state();
        self.db = None;
    }

    /// Pause the OPFS SAH pool and release the origin-wide Web Lock after all
    /// `WasmMlsClient` handles in this Worker have been closed.
    #[wasm_bindgen(js_name = releaseOpfsLock)]
    pub fn release_opfs_lock() -> Result<(), JsValue> {
        SqliteConn::release_opfs_owner().map_err(|e| JsValue::from_str(&e.to_string()))
    }
}

impl WasmMlsClient {
    pub(crate) fn invalidate_archive_gateway(&self) {
        self.archive_gateway_generation
            .set(self.archive_gateway_generation.get().wrapping_add(1));
        *self.archive_gateway.borrow_mut() = None;
        if let Some(mut guard) = self.mailbox_session.try_lock() {
            *guard = None;
        }
    }

    pub(crate) fn invalidate_archive_inventories(&self) {
        if let Some(cached) = self.archive_gateway.borrow().as_ref() {
            cached.gateway.verified_inventories.borrow_mut().clear();
        }
    }

    pub(crate) fn evict_epoch_roster_cache(&self, group_id: &[u8]) {
        self.epoch_roster_cache
            .borrow_mut()
            .retain(|(gid, _), _| gid.as_slice() != group_id);
        self.peer_floor_cache
            .borrow_mut()
            .retain(|(gid, _), _| gid.as_slice() != group_id);
    }

    #[doc(hidden)]
    pub fn peer_floor_group_load_count(&self) -> u64 {
        self.peer_floor_group_loads.get()
    }

    #[doc(hidden)]
    pub async fn flush_labyrinth_queue_for_conversation(
        &self,
        conversation_id: &str,
    ) -> Result<u32, JsValue> {
        self.flush_labyrinth_queue_impl(Some(conversation_id))
            .await
            .map_err(mls_to_js_err)
    }

    #[doc(hidden)]
    pub fn test_backend(&self) -> Rc<SqliteConn> {
        self.db
            .as_ref()
            .expect("WasmMlsClient handle is open")
            .backend()
            .clone()
    }

    pub(crate) fn cached_epoch_roster(
        &self,
        group_id: &[u8],
        epoch: i64,
    ) -> Result<CachedEpochRoster, MLSError> {
        let cache_key = (group_id.to_vec(), epoch);
        if let Some(cached) = self.epoch_roster_cache.borrow().get(&cache_key) {
            return Ok(cached.clone());
        }
        let db = self.require_db_mls()?;
        let provider = db.openmls_provider()?;
        let Some(group) = MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id))
            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
        else {
            return Ok(CachedEpochRoster {
                leaves: Vec::new(),
                leaves_with_keys: Vec::new(),
                member_dids: Vec::new(),
            });
        };
        let is_active = group.is_active();
        let actual_epoch = group.epoch().as_u64() as i64;
        let mut leaves = Vec::new();
        let mut leaves_with_keys = Vec::new();
        let mut seen_dids = BTreeSet::new();
        let mut member_dids = Vec::new();
        for member in group.members() {
            if let Ok((did, dev)) =
                catbird_mls::client::chat_wire::parse_scoped_credential_did_device(
                    member.credential.serialized_content(),
                )
            {
                if seen_dids.insert(did.clone()) {
                    member_dids.push(did.clone());
                }
                if let Ok(pk) = <[u8; 32]>::try_from(member.signature_key.as_slice()) {
                    leaves_with_keys.push((did.clone(), dev.clone(), pk));
                }
                leaves.push((did, dev));
            }
        }
        let roster = CachedEpochRoster {
            leaves: if is_active { leaves } else { Vec::new() },
            leaves_with_keys: if is_active {
                leaves_with_keys
            } else {
                Vec::new()
            },
            member_dids,
        };
        if is_active && actual_epoch == epoch {
            let mut cache = self.epoch_roster_cache.borrow_mut();
            if cache.len() >= 512 {
                cache.clear();
            }
            cache.insert(cache_key, roster.clone());
        }
        Ok(roster)
    }

    #[doc(hidden)]
    pub async fn warm_service_auth_for_nsid_test(&self, nsid: &str, desired: usize) -> usize {
        let Some((session_token, _)) = self.live_session() else {
            return 0;
        };
        self.warm_service_auth_tokens(&session_token, nsid, desired)
            .await
    }

    #[doc(hidden)]
    pub fn pooled_service_auth_count_test(&self, nsid: &str) -> usize {
        self.service_auth_pool
            .borrow_mut()
            .queued_count(nsid, now_ms())
    }

    #[doc(hidden)]
    pub fn open_with_db_path(
        account_did: String,
        device_id: String,
        home_ds_did: String,
        home_ds_endpoint: String,
        pds_endpoint: String,
        db_key_hex: String,
        db_path: &str,
    ) -> Result<WasmMlsClient, JsValue> {
        let normalized_did = normalize_account_did(&account_did).map_err(mls_to_js_err)?;
        let did_hash = account_did_hash_hex(&normalized_did).map_err(mls_to_js_err)?;
        if device_id.trim().is_empty() {
            return Err(JsValue::from_str("device_id must not be empty"));
        }
        let db_key_hex = Zeroizing::new(db_key_hex);
        let (conn, local_state_was_reset) =
            SqliteConn::open_or_reset_unsupported(db_path, &db_key_hex)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
        drop(db_key_hex);
        if local_state_was_reset {
            tracing::warn!(
                account_did = %normalized_did,
                generation = crate::protocol::CHAT_DATA_GENERATION,
                "wiped unsupported pre-cutover OPFS chat database and initialized a fresh local database"
            );
        }
        let conn = Rc::new(conn);
        let db = WasmAccountDb::new(conn);
        let ts = now_ms();
        db.write_tx(|tx| {
            tx.repair_legacy_erasure_evidence(ts)?;
            Self::repair_recovery_generation_tx(tx, ts)?;
            tx.put_account_meta("owner_did", &normalized_did, ts)?;
            tx.put_account_meta("device_id", &device_id, ts)?;
            tx.put_account_meta("home_ds_did", &home_ds_did, ts)?;
            tx.put_account_meta("home_ds_endpoint", &home_ds_endpoint, ts)?;
            tx.put_account_meta("pds_endpoint", &pds_endpoint, ts)?;
            Ok(())
        })
        .map_err(mls_to_js_err)?;

        Ok(Self {
            account_did: normalized_did,
            account_did_hash: did_hash,
            device_id,
            home_ds_did,
            home_ds_endpoint,
            pds_endpoint,
            auth_token: RefCell::new(None),
            petrel_auth: RefCell::new(None),
            http: reqwest::Client::new(),
            db: Some(db),
            pending_otc_initiator: RefCell::new(None),
            pending_otc_offer_digits: RefCell::new(None),
            room_sync: RoomSyncLocks::default(),
            did_verify_locks: DidVerifyLocks::default(),
            archive_flush: Rc::default(),
            recovery_changes: Rc::default(),
            epoch_roster_cache: RefCell::new(HashMap::new()),
            peer_floor_cache: Rc::new(RefCell::new(HashMap::new())),
            peer_floor_group_loads: Rc::new(std::cell::Cell::new(0)),
            last_read_states: RefCell::new(HashMap::new()),
            service_auth_pool: Rc::new(RefCell::new(ServiceAuthTokenPool::default())),
            space_credential_cache: Rc::new(RefCell::new(HashMap::new())),
            pds_device_key_cache: Rc::new(RefCell::new(HashMap::new())),
            archive_gateway_generation: Rc::new(std::cell::Cell::new(0)),
            archive_gateway: Rc::new(RefCell::new(None)),
            mailbox_session: Rc::new(futures_util::lock::Mutex::new(None)),
            platform_change_observer: Rc::new(RefCell::new(None)),
            reported_unrecognized_own_devices: Rc::new(RefCell::new(BTreeSet::new())),
            local_state_was_reset,
            pending_erasure_db_path: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn open_in_memory_for_test(
        account_did: String,
        device_id: String,
        home_ds_did: String,
        home_ds_endpoint: String,
        pds_endpoint: String,
        db_key_hex: String,
    ) -> Result<WasmMlsClient, JsValue> {
        let normalized_did = normalize_account_did(&account_did).map_err(mls_to_js_err)?;
        let did_hash = account_did_hash_hex(&normalized_did).map_err(mls_to_js_err)?;
        let conn = Rc::new(
            SqliteConn::open_in_memory(&db_key_hex)
                .map_err(|e| JsValue::from_str(&e.to_string()))?,
        );
        let db = WasmAccountDb::new(conn);
        let ts = now_ms();
        db.write_tx(|tx| {
            tx.put_account_meta("owner_did", &normalized_did, ts)?;
            tx.put_account_meta("device_id", &device_id, ts)?;
            tx.put_account_meta("home_ds_did", &home_ds_did, ts)?;
            tx.put_account_meta("home_ds_endpoint", &home_ds_endpoint, ts)?;
            tx.put_account_meta("pds_endpoint", &pds_endpoint, ts)?;
            Ok(())
        })
        .map_err(mls_to_js_err)?;
        Ok(Self {
            account_did: normalized_did,
            account_did_hash: did_hash,
            device_id,
            home_ds_did,
            home_ds_endpoint,
            pds_endpoint,
            auth_token: RefCell::new(None),
            petrel_auth: RefCell::new(None),
            http: reqwest::Client::new(),
            db: Some(db),
            pending_otc_initiator: RefCell::new(None),
            pending_otc_offer_digits: RefCell::new(None),
            room_sync: RoomSyncLocks::default(),
            did_verify_locks: DidVerifyLocks::default(),
            archive_flush: Rc::default(),
            recovery_changes: Rc::default(),
            epoch_roster_cache: RefCell::new(HashMap::new()),
            peer_floor_cache: Rc::new(RefCell::new(HashMap::new())),
            peer_floor_group_loads: Rc::new(std::cell::Cell::new(0)),
            last_read_states: RefCell::new(HashMap::new()),
            service_auth_pool: Rc::new(RefCell::new(ServiceAuthTokenPool::default())),
            space_credential_cache: Rc::new(RefCell::new(HashMap::new())),
            pds_device_key_cache: Rc::new(RefCell::new(HashMap::new())),
            archive_gateway_generation: Rc::new(std::cell::Cell::new(0)),
            archive_gateway: Rc::new(RefCell::new(None)),
            mailbox_session: Rc::new(futures_util::lock::Mutex::new(None)),
            platform_change_observer: Rc::new(RefCell::new(None)),
            reported_unrecognized_own_devices: Rc::new(RefCell::new(BTreeSet::new())),
            local_state_was_reset: false,
            pending_erasure_db_path: None,
        })
    }

    /// Emit a desktop-compatible `PlatformChangeEvent` JSON value to the registered JS observer.
    ///
    /// Clones the callback handle before invoking so no `RefCell` borrow is ever held across JS
    /// execution, and swallows JS callback errors so observer failures never abort MLS sync.
    pub(crate) fn notify_platform_change(
        &self,
        event: catbird_mls::client::traits::PlatformChangeEvent,
    ) {
        let callback = self.platform_change_observer.borrow().clone();
        let Some(callback) = callback else {
            return;
        };
        let Ok(json) = serde_json::to_string(&event) else {
            return;
        };
        let Ok(js_payload) = js_sys::JSON::parse(&json) else {
            return;
        };
        if let Err(err) = callback.call1(&JsValue::NULL, &js_payload) {
            tracing::warn!(?err, "platform change observer callback threw in JS");
        }
    }

    /// Report an unrecognized own device once per handle session, matching desktop
    /// `CatbirdMlsClient::notify_unrecognized_own_device`.
    pub(crate) fn notify_unrecognized_own_device(&self, device_id: &str, status: &str) {
        let first_report = self
            .reported_unrecognized_own_devices
            .borrow_mut()
            .insert(device_id.to_owned());
        if first_report {
            self.notify_platform_change(
                catbird_mls::client::traits::PlatformChangeEvent::UnrecognizedOwnDeviceDetected {
                    device_id: device_id.to_owned(),
                    status: status.to_owned(),
                },
            );
        }
    }

    pub(crate) async fn cross_check_witness_impl(
        &self,
        target_did: Option<&str>,
        endpoint_override: Option<&str>,
    ) -> Result<catbird_mls::client::witness::WitnessCrossCheckReport, MLSError> {
        use catbird_mls::client::witness::{
            build_witness_actor_url, cross_check_devices_against_witness, witness_anomaly_meta_key,
            WitnessActorSnapshot, WitnessCrossCheckReport, MAX_WITNESS_RESPONSE_BYTES,
            WITNESS_ENDPOINT_META_KEY,
        };

        let normalized_target = match target_did.map(str::trim).filter(|s| !s.is_empty()) {
            Some(did) => normalize_account_did(did)?,
            None => self.account_did.clone(),
        };

        let db = self.require_db_mls()?;
        let endpoint = match endpoint_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(url) => Some(url.to_owned()),
            None => db
                .backend()
                .get_account_meta(WITNESS_ENDPOINT_META_KEY)?
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
        };
        let Some(endpoint) = endpoint else {
            return Ok(WitnessCrossCheckReport::default());
        };
        let Ok(url) = build_witness_actor_url(&endpoint, &normalized_target) else {
            return Ok(WitnessCrossCheckReport::default());
        };

        let mut pds_devices = db
            .backend()
            .get_account_meta(&format!("authorized_device_keys:{normalized_target}"))?
            .map(|raw| crate::security_policy::parse_authorized_device_keys_json(&raw))
            .unwrap_or_default();
        if pds_devices.is_empty() {
            let cached_pairs = self
                .pds_device_key_cache
                .borrow()
                .get(&normalized_target)
                .map(|entry| entry.pairs.clone());
            if let Some(pairs) = cached_pairs {
                for (dev_id, pk) in pairs {
                    if pk.len() == 32 {
                        pds_devices.insert(dev_id, pk);
                    }
                }
            }
        }

        let out = match crate::wasm_client_sync::send_bounded_http(
            self.http.get(&url).header("Accept", "application/json"),
            MAX_WITNESS_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        {
            Ok(out) => out,
            Err(_) => return Ok(WitnessCrossCheckReport::default()),
        };
        if !(200..300).contains(&out.status) {
            return Ok(WitnessCrossCheckReport::default());
        }
        let Ok(snapshot) = serde_json::from_slice::<WitnessActorSnapshot>(&out.body) else {
            return Ok(WitnessCrossCheckReport::default());
        };

        let report =
            cross_check_devices_against_witness(&normalized_target, &pds_devices, &snapshot);

        if let Some(witness_floor) =
            catbird_mls::client::partridge_leaf_ext::max_witness_epoch_floor(&snapshot)
        {
            let floor_key =
                catbird_mls::client::partridge_leaf_ext::partridge_witness_epoch_floor_key(
                    &normalized_target,
                );
            let ts = now_ms();
            let _ = db.write_tx(|tx| {
                let current = tx
                    .get_account_meta(&floor_key)?
                    .and_then(|raw| raw.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                if witness_floor > current {
                    tx.put_account_meta(&floor_key, &witness_floor.to_string(), ts)?;
                }
                Ok(())
            });
        }

        if report.anomalies_detected {
            if let Ok(summary_json) = serde_json::to_string(&report) {
                let ts = now_ms();
                let _ = db.write_tx(|tx| {
                    tx.put_account_meta(
                        &witness_anomaly_meta_key(&normalized_target),
                        &summary_json,
                        ts,
                    )
                });
            }
            if normalized_target == self.account_did {
                for dev in &report.missing_from_pds_devices {
                    self.notify_unrecognized_own_device(dev, "witness_only");
                }
                for dev in &report.divergent_device_keys {
                    self.notify_unrecognized_own_device(dev, "witness_divergent");
                }
            } else {
                self.notify_platform_change(
                    catbird_mls::client::traits::PlatformChangeEvent::PeerIdentityKeyChanged {
                        peer_did: normalized_target,
                    },
                );
            }
        }

        Ok(report)
    }

    #[doc(hidden)]
    pub async fn open_with_db_path_async(
        account_did: String,
        device_id: String,
        home_ds_did: String,
        home_ds_endpoint: String,
        pds_endpoint: String,
        db_key_hex: String,
        db_path: &str,
    ) -> Result<WasmMlsClient, JsValue> {
        SqliteConn::initialize_opfs().await.map_err(|e| {
            JsValue::from_str(&format!("Persistent encrypted storage unavailable: {e}"))
        })?;
        let client = Self::open_with_db_path(
            account_did,
            device_id,
            home_ds_did,
            home_ds_endpoint,
            pds_endpoint,
            db_key_hex,
            db_path,
        )?;
        client.ensure_legacy_credential_idb_purged_once().await;
        Ok(client)
    }

    #[doc(hidden)]
    pub async fn test_resolve_did_document(
        &self,
        did: &str,
        force_refresh: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        self.resolve_did_document_with_options("test-session", did, force_refresh)
            .await
            .map_err(|e| e.to_string())
    }

    #[doc(hidden)]
    pub async fn test_resolve_peer_home_ds_did(
        &self,
        did: &str,
        force_refresh: bool,
    ) -> Result<Option<String>, String> {
        self.resolve_peer_home_ds_did_with_options("test-session", did, force_refresh)
            .await
            .map_err(|e| e.to_string())
    }

    #[doc(hidden)]
    pub async fn test_verify_peer_device_keys_via_pds(
        &self,
        did: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, String> {
        self.verify_peer_device_keys_via_pds("test-session", did)
            .await
            .map_err(|e| e.to_string())
    }

    #[doc(hidden)]
    pub async fn test_verify_peer_device_keys_cached(
        &self,
        did: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, String> {
        self.verify_peer_device_keys_cached("test-session", did)
            .await
            .map_err(|e| e.to_string())
    }

    #[doc(hidden)]
    pub async fn test_pds_device_key(&self, did: &str, device: &str) -> Result<Vec<u8>, String> {
        let mut peer_map = std::collections::BTreeMap::new();
        self.pds_device_key("test-session", &mut peer_map, did, device)
            .await
            .map_err(|e| e.to_string())
    }

    #[doc(hidden)]
    pub async fn test_pds_device_key_cached(
        &self,
        did: &str,
        device: &str,
    ) -> Result<Vec<u8>, String> {
        let mut peer_map = std::collections::BTreeMap::new();
        self.pds_device_key_cached("test-session", &mut peer_map, did, device)
            .await
            .map_err(|e| e.to_string())
    }

    #[doc(hidden)]
    pub async fn test_verify_peer_device_keys_batch(
        &self,
        dids: Vec<String>,
    ) -> Result<std::collections::BTreeMap<String, Vec<(String, Vec<u8>)>>, String> {
        self.verify_peer_device_keys_batch("test-session", dids)
            .await
            .map_err(|e| e.to_string())
    }

    #[doc(hidden)]
    pub async fn test_verify_peer_device_keys_batch_cached(
        &self,
        dids: Vec<String>,
    ) -> Result<std::collections::BTreeMap<String, Vec<(String, Vec<u8>)>>, String> {
        self.verify_peer_device_keys_batch_cached("test-session", dids)
            .await
            .map_err(|e| e.to_string())
    }

    pub(crate) async fn ensure_legacy_credential_idb_purged_once(&self) {
        const PURGED_KEY: &str = "legacy_idb_credentials_purged_v1";
        let already = self
            .db
            .as_ref()
            .and_then(|db| db.backend().get_account_meta(PURGED_KEY).ok().flatten());
        if already.as_deref() == Some("true") {
            return;
        }
        purge_legacy_credential_idb_best_effort(None).await;
        if let Some(db) = self.db.as_ref() {
            let ts = now_ms();
            let _ = db.write_tx(|tx| tx.put_account_meta(PURGED_KEY, "true", ts));
        }
    }
}

pub(crate) async fn purge_legacy_credential_idb_best_effort(extra_prefix: Option<&str>) {
    let global = js_sys::global();
    let Ok(idb_val) = js_sys::Reflect::get(&global, &JsValue::from_str("indexedDB")) else {
        return;
    };
    if idb_val.is_null() || idb_val.is_undefined() {
        return;
    }
    let Ok(factory) = idb_val.dyn_into::<web_sys::IdbFactory>() else {
        return;
    };
    let mut names = BTreeSet::from([
        "catbird-mls-credentials".to_string(),
        "catbird_mls-credentials".to_string(),
    ]);
    if let Some(prefix) = extra_prefix.map(str::trim).filter(|p| !p.is_empty()) {
        names.insert(format!("{prefix}-credentials"));
    }
    for name in names {
        let Ok(req) = factory.delete_database(&name) else {
            continue;
        };
        let mut on_success_slot = None;
        let mut on_error_slot = None;
        let mut on_blocked_slot = None;
        let mut timer_guard = None;
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            let r1 = resolve.clone();
            let r2 = resolve.clone();
            let r3 = resolve.clone();
            let on_success = Closure::once(move |_: web_sys::Event| {
                let _ = r1.call0(&JsValue::NULL);
            });
            let on_error = Closure::once(move |_: web_sys::Event| {
                let _ = r2.call0(&JsValue::NULL);
            });
            let on_blocked = Closure::once(move |_: web_sys::Event| {
                let _ = r3.call0(&JsValue::NULL);
            });
            req.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
            req.set_onerror(Some(on_error.as_ref().unchecked_ref()));
            req.set_onblocked(Some(on_blocked.as_ref().unchecked_ref()));
            on_success_slot = Some(on_success);
            on_error_slot = Some(on_error);
            on_blocked_slot = Some(on_blocked);
            if let Some(guard) = TimerGuard::set_timeout(&resolve, 250.0) {
                timer_guard = Some(guard);
            } else {
                let _ = resolve.call0(&JsValue::NULL);
            }
        });
        let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
        drop(timer_guard);
        req.set_onsuccess(None);
        req.set_onerror(None);
        req.set_onblocked(None);
        drop((on_success_slot, on_error_slot, on_blocked_slot));
    }
}

fn minify_validated_json_raw(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut in_string = false;
    let mut escape = false;
    for &b in bytes {
        if in_string {
            out.push(b);
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
        } else if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
            continue;
        } else {
            if b == b'"' {
                in_string = true;
            }
            out.push(b);
        }
    }
    out
}

fn is_hex_len(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verify_optional_tls_artifacts(node: &serde_json::Value) -> Result<usize, String> {
    use openmls::prelude::tls_codec::Deserialize as _;
    let mut decoded = 0usize;
    match node {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if let Some(hex_str) = v.as_str() {
                    if k == "key_package_tls_hex" || k == "keyPackageTlsHex" {
                        let raw =
                            hex::decode(hex_str).map_err(|e| format!("invalid {k} hex: {e}"))?;
                        let kp_in = KeyPackageIn::tls_deserialize_exact(&raw)
                            .map_err(|e| format!("invalid KeyPackage TLS in {k}: {e:?}"))?;
                        let crypto = openmls_libcrux_crypto::Provider::default();
                        let kp_verified = kp_in
                            .validate(crypto.crypto(), ProtocolVersion::Mls10)
                            .map_err(|e| {
                            format!("KeyPackage validation failed in {k}: {e:?}")
                        })?;
                        if kp_verified.ciphersuite() != CIPHERSUITE {
                            return Err(format!(
                                "KeyPackage ciphersuite {:?} != expected {:?}",
                                kp_verified.ciphersuite(),
                                CIPHERSUITE
                            ));
                        }
                        decoded += 1;
                    } else if matches!(
                        k.as_str(),
                        "welcome_tls_hex"
                            | "commit_tls_hex"
                            | "private_message_tls_hex"
                            | "mls_message_tls_hex"
                            | "welcomeTlsHex"
                            | "commitTlsHex"
                            | "privateMessageTlsHex"
                            | "mlsMessageTlsHex"
                    ) {
                        let raw =
                            hex::decode(hex_str).map_err(|e| format!("invalid {k} hex: {e}"))?;
                        let _msg = MlsMessageIn::tls_deserialize_exact(&raw)
                            .map_err(|e| format!("invalid MlsMessage TLS in {k}: {e:?}"))?;
                        decoded += 1;
                    }
                } else {
                    decoded += verify_optional_tls_artifacts(v)?;
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                decoded += verify_optional_tls_artifacts(item)?;
            }
        }
        _ => {}
    }
    Ok(decoded)
}

#[derive(serde::Deserialize)]
struct GoldenTranscriptRawEnvelope {
    schema_version: String,
    index: u8,
    slug: String,
    category: String,
    seed: u64,
    wire_frames: serde_json::Value,
    wire_digest_blake3: String,
    conversations: serde_json::Value,
    devices: serde_json::Value,
    assertions: serde_json::Value,
    post_state_blake3: String,
    #[serde(flatten)]
    extra: std::collections::BTreeMap<String, serde_json::Value>,
}

#[derive(serde::Deserialize)]
struct GoldenWireFrameView {
    seq: u64,
    device_id: String,
    method: String,
    url: String,
    status: u16,
    request_body_blake3: String,
    response_body_blake3: String,
    #[serde(default)]
    space: Option<String>,
}

#[derive(serde::Deserialize)]
struct GoldenMessageView {
    message_id: String,
    seq: i64,
    epoch: i64,
    sender_did: String,
    plaintext: String,
}

#[derive(serde::Deserialize)]
struct GoldenConversationView {
    conversation_id: String,
    is_direct: bool,
    epoch: u64,
    tree_hash_hex: String,
    roster: Vec<String>,
    active_leaf_count: usize,
    messages: Vec<GoldenMessageView>,
    read_through_seq: u64,
}

#[derive(serde::Deserialize)]
struct GoldenDeviceView {
    label: String,
    did: String,
    device_id: String,
    home_ds_did: String,
    handle_open: bool,
    pending_approval: bool,
    conversation_epochs: std::collections::BTreeMap<String, u64>,
    read_watermarks: std::collections::BTreeMap<String, u64>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct GoldenWasmVerificationReport {
    index: u8,
    slug: String,
    category: String,
    seed: u64,
    wire_frame_count: usize,
    conversation_count: usize,
    message_count: usize,
    open_device_count: usize,
    tls_artifacts_decoded: usize,
    wire_digest_blake3: String,
    post_state_blake3: String,
}

#[derive(serde::Deserialize)]
struct GoldenManifestFileEntry {
    filename: String,
    bytes: Vec<u8>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct GoldenManifestVerificationReport {
    verified_count: usize,
    manifest_sha256: String,
}

/// Verify `MANIFEST.sha256` and raw SHA-256 digests of all 50 `T7-GOLDEN-50` transcripts inside WASM (`C5`).
#[wasm_bindgen(js_name = verifyGoldenManifest)]
pub fn verify_golden_manifest(manifest_raw: &str, entries_js: JsValue) -> Result<JsValue, JsValue> {
    let files: Vec<GoldenManifestFileEntry> = serde_wasm_bindgen::from_value(entries_js)
        .map_err(|e| JsValue::from_str(&format!("invalid file entries: {e}")))?;
    let mut expected = std::collections::BTreeMap::new();
    for line in manifest_raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((sha, fname)) = trimmed.split_once("  ") else {
            return Err(JsValue::from_str(&format!(
                "malformed MANIFEST.sha256 line: {line}"
            )));
        };
        if !is_hex_len(sha, 64) {
            return Err(JsValue::from_str(&format!(
                "invalid SHA-256 hex in MANIFEST.sha256 for {fname}"
            )));
        }
        if fname.is_empty() || expected.insert(fname, sha.to_ascii_lowercase()).is_some() {
            return Err(JsValue::from_str(
                "empty or duplicate transcript name in MANIFEST.sha256",
            ));
        }
    }
    if expected.len() != 50 {
        return Err(JsValue::from_str(&format!(
            "MANIFEST.sha256 must list 50 transcripts, found {}",
            expected.len()
        )));
    }
    if files.len() != 50 {
        return Err(JsValue::from_str(&format!(
            "expected 50 transcript payloads, received {}",
            files.len()
        )));
    }
    let by_name: std::collections::BTreeMap<&str, &[u8]> = files
        .iter()
        .map(|f| (f.filename.as_str(), f.bytes.as_slice()))
        .collect();
    for (fname, expected_sha) in &expected {
        let Some(raw_bytes) = by_name.get(fname) else {
            return Err(JsValue::from_str(&format!(
                "missing transcript file listed in MANIFEST.sha256: {fname}"
            )));
        };
        let actual_sha = hex::encode(Sha256::digest(raw_bytes));
        if &actual_sha != expected_sha {
            return Err(JsValue::from_str(&format!(
                "SHA-256 mismatch for {fname}: expected {expected_sha}, got {actual_sha}"
            )));
        }
    }
    let manifest_sha256 = hex::encode(Sha256::digest(manifest_raw.as_bytes()));
    to_js_val(&GoldenManifestVerificationReport {
        verified_count: expected.len(),
        manifest_sha256,
    })
}

/// Cryptographically verify a `T7-GOLDEN-50` transcript JSON inside compiled WASM (`C5`),
/// including `blake3` wire/post-state digests, `SpaceUri` & DID validation, optional TLS `0x0010`
/// artifact decoding, and unified `WasmAccountDb<SqliteConn>` SQLite round-trip projection.
#[wasm_bindgen(js_name = verifyGoldenTranscriptJson)]
pub fn verify_golden_transcript_json(raw_json: &str) -> Result<JsValue, JsValue> {
    const VALID_CATEGORIES: &[&str] = &[
        "direct1_to1",
        "group_chat",
        "multidevice1_to4_leaves",
        "epoch_ratchets",
        "federated_ds_relay_reset",
        "y7_pruning_space_backfill",
        "d2_device_approval",
        "d3_deletion",
        "d4_pq_otc_reindex",
        "y8_read_state",
    ];

    let env: GoldenTranscriptRawEnvelope = serde_json::from_str(raw_json)
        .map_err(|e| JsValue::from_str(&format!("invalid GoldenTranscript JSON: {e}")))?;
    if env.schema_version != "catbird.golden-transcript.v1" {
        return Err(JsValue::from_str(&format!(
            "unsupported schema_version: {}",
            env.schema_version
        )));
    }
    if !(1..=50).contains(&env.index) || env.slug.trim().is_empty() {
        return Err(JsValue::from_str("invalid transcript index or empty slug"));
    }
    if !VALID_CATEGORIES.contains(&env.category.as_str()) {
        return Err(JsValue::from_str(&format!(
            "unknown golden category: {}",
            env.category
        )));
    }

    let wire_frames_raw =
        crate::security_policy::extract_top_level_json_field_raw(raw_json, "wire_frames")
            .map_err(|e| JsValue::from_str(&format!("extract wire_frames raw slice: {e}")))?;
    let wire_bytes = minify_validated_json_raw(wire_frames_raw);
    let computed_wire_blake3 = blake3::hash(&wire_bytes).to_hex().to_string();
    if computed_wire_blake3 != env.wire_digest_blake3 {
        return Err(JsValue::from_str(&format!(
            "wire_digest_blake3 mismatch on #{:02} ({}): expected {}, computed {}",
            env.index, env.slug, env.wire_digest_blake3, computed_wire_blake3
        )));
    }

    let post_state_bytes = serde_json::to_vec(&serde_json::json!({
        "conversations": &env.conversations,
        "devices": &env.devices,
        "assertions": &env.assertions,
    }))
    .map_err(|e| JsValue::from_str(&format!("serialize post_state: {e}")))?;
    let computed_post_blake3 = blake3::hash(&post_state_bytes).to_hex().to_string();
    if computed_post_blake3 != env.post_state_blake3 {
        return Err(JsValue::from_str(&format!(
            "post_state_blake3 mismatch on #{:02} ({}): expected {}, computed {}",
            env.index, env.slug, env.post_state_blake3, computed_post_blake3
        )));
    }

    let wire_frames_val = env.wire_frames;
    let wire_frames: Vec<GoldenWireFrameView> = serde_json::from_str(wire_frames_raw)
        .map_err(|e| JsValue::from_str(&format!("parse typed wire_frames: {e}")))?;
    let conversations: Vec<GoldenConversationView> = serde_json::from_value(env.conversations)
        .map_err(|e| JsValue::from_str(&format!("parse typed conversations: {e}")))?;
    let devices: Vec<GoldenDeviceView> = serde_json::from_value(env.devices)
        .map_err(|e| JsValue::from_str(&format!("parse typed devices: {e}")))?;

    let mut prev_wire_seq = 0u64;
    for wf in &wire_frames {
        if wf.seq <= prev_wire_seq {
            return Err(JsValue::from_str("non-monotonic wire_frames.seq"));
        }
        prev_wire_seq = wf.seq;
        if wf.device_id.trim().is_empty() || wf.method.trim().is_empty() || wf.url.trim().is_empty()
        {
            return Err(JsValue::from_str(
                "empty device_id/method/url in wire_frame",
            ));
        }
        if wf.status < 100 || wf.status >= 600 {
            return Err(JsValue::from_str("invalid HTTP status in wire_frame"));
        }
        if !is_hex_len(&wf.request_body_blake3, 64) || !is_hex_len(&wf.response_body_blake3, 64) {
            return Err(JsValue::from_str(
                "invalid 64-hex request/response blake3 digest in wire_frame",
            ));
        }
        if let Some(space) = &wf.space {
            atproto_spaces::SpaceUri::parse_hedged(space).map_err(|e| {
                JsValue::from_str(&format!("invalid wire_frame SpaceUri '{space}': {e}"))
            })?;
        }
    }

    let mut tls_artifacts_decoded =
        verify_optional_tls_artifacts(&wire_frames_val).map_err(|e| JsValue::from_str(&e))?;
    for v in env.extra.values() {
        tls_artifacts_decoded +=
            verify_optional_tls_artifacts(v).map_err(|e| JsValue::from_str(&e))?;
    }

    let mut total_messages = 0usize;
    for conv in &conversations {
        if conv.conversation_id.trim().is_empty() {
            return Err(JsValue::from_str("empty conversation_id"));
        }
        if !conv.tree_hash_hex.is_empty() && !is_hex_len(&conv.tree_hash_hex, 64) {
            return Err(JsValue::from_str("invalid tree_hash_hex length"));
        }
        for member_did in &conv.roster {
            normalize_account_did(member_did).map_err(mls_to_js_err)?;
        }
        let mut prev_msg_seq = 0i64;
        for msg in &conv.messages {
            normalize_account_did(&msg.sender_did).map_err(mls_to_js_err)?;
            if msg.seq <= 0 || msg.seq < prev_msg_seq {
                return Err(JsValue::from_str(&format!(
                    "I2 monotonic seq violated in {}: {} after {}",
                    conv.conversation_id, msg.seq, prev_msg_seq
                )));
            }
            prev_msg_seq = msg.seq;
            total_messages += 1;
        }
        if conv.is_direct && conv.roster.len() > 2 {
            return Err(JsValue::from_str(
                "direct conversation exceeded 2 root DIDs",
            ));
        }
        let _ = (conv.epoch, conv.active_leaf_count);
    }

    let mut open_device_count = 0usize;
    for (dev_idx, dev) in devices.iter().enumerate() {
        let norm_did = normalize_account_did(&dev.did).map_err(mls_to_js_err)?;
        if !atproto_spaces::is_valid_did(&dev.home_ds_did) {
            return Err(JsValue::from_str(&format!(
                "invalid home_ds_did: {}",
                dev.home_ds_did
            )));
        }
        let mailbox_uri = personal_mailbox_space_uri(&norm_did);
        atproto_spaces::SpaceUri::parse(&mailbox_uri)
            .map_err(|e| JsValue::from_str(&format!("invalid mailbox SpaceUri: {e}")))?;

        if dev.pending_approval && !dev.read_watermarks.is_empty() {
            return Err(JsValue::from_str(&format!(
                "D-2 violation: pending-approval device {} recorded read_watermarks",
                dev.label
            )));
        }
        if !dev.handle_open {
            continue;
        }
        open_device_count += 1;

        // Exercise real WASM SQLite (`WasmAccountDb<Rc<SqliteConn>>`) persistence & readback.
        let key_hex = hex::encode(Sha256::digest(
            format!("golden-50:{}:{}:{dev_idx}", env.index, dev.device_id).as_bytes(),
        ));
        let conn = Rc::new(
            SqliteConn::open_in_memory(&key_hex)
                .map_err(|e| JsValue::from_str(&format!("WASM SQLite open_in_memory: {e}")))?,
        );
        let db = WasmAccountDb::new(conn);
        db.write_tx(|tx| {
            tx.put_account_meta("owner_did", &norm_did, 1)?;
            tx.put_account_meta("device_id", &dev.device_id, 1)?;
            tx.put_account_meta("home_ds_did", &dev.home_ds_did, 1)?;
            tx.put_account_meta(
                "device_pending_approval",
                if dev.pending_approval {
                    "true"
                } else {
                    "false"
                },
                1,
            )?;
            for (cid, &epoch) in &dev.conversation_epochs {
                let Some(conv) = conversations.iter().find(|c| &c.conversation_id == cid) else {
                    continue;
                };
                let max_seq = conv.messages.iter().map(|m| m.seq).max().unwrap_or(0);
                let watermark = dev.read_watermarks.get(cid).copied().unwrap_or(0) as i64;
                let unread_count =
                    conv.messages.iter().filter(|m| m.seq > watermark).count() as i64;
                let group_id = Sha256::digest(cid.as_bytes()).to_vec();
                tx.upsert_conversation(&catbird_mls::storage::ConversationRow {
                    conversation_id: cid.clone(),
                    group_id: group_id.clone(),
                    generation: 0,
                    epoch: epoch as i64,
                    last_seq: max_seq.max(conv.read_through_seq as i64),
                    sequencer_did: dev.home_ds_did.clone(),
                    space_uri: Some(mailbox_uri.clone()),
                    title: (!conv.is_direct).then(|| format!("group-{cid}")),
                    unread_count,
                    updated_at_ms: 1_763_000_000_000 + (env.index as i64),
                })?;
                if watermark > 0 {
                    tx.put_account_meta(
                        &format!("read_watermark:{cid}"),
                        &watermark.to_string(),
                        1,
                    )?;
                }
                for msg in &conv.messages {
                    tx.insert_message(&catbird_mls::storage::MessageRow {
                        message_id: msg.message_id.clone(),
                        conversation_id: cid.clone(),
                        group_id: group_id.clone(),
                        epoch: msg.epoch,
                        seq: msg.seq,
                        sender_did: msg.sender_did.clone(),
                        sender_device_id: dev.device_id.clone(),
                        plaintext_json: serde_json::json!({
                            "type": "text",
                            "text": msg.plaintext,
                        })
                        .to_string(),
                        created_at_ms: 1_763_000_000_000 + msg.seq,
                        is_own: msg.sender_did == norm_did,
                    })?;
                }
            }
            Ok(())
        })
        .map_err(mls_to_js_err)?;

        let stored_owner = db
            .backend()
            .get_account_meta("owner_did")
            .map_err(mls_to_js_err)?;
        if stored_owner.as_deref() != Some(norm_did.as_str()) {
            return Err(JsValue::from_str("owner_did round-trip mismatch"));
        }
        let stored_convos = db
            .backend()
            .list_conversations(None, 100)
            .map_err(mls_to_js_err)?;
        for (cid, &expected_epoch) in &dev.conversation_epochs {
            let Some(conv) = conversations.iter().find(|c| &c.conversation_id == cid) else {
                continue;
            };
            let Some(row) = stored_convos.iter().find(|r| &r.conversation_id == cid) else {
                return Err(JsValue::from_str(&format!(
                    "missing persisted conversation {cid}"
                )));
            };
            if row.epoch != expected_epoch as i64 {
                return Err(JsValue::from_str(&format!(
                    "conversation epoch mismatch for {cid}"
                )));
            }
            let stored_msgs = db
                .backend()
                .list_messages(cid, None, 250)
                .map_err(mls_to_js_err)?;
            if stored_msgs.len() != conv.messages.len() {
                return Err(JsValue::from_str(&format!(
                    "persisted message count mismatch for {cid}: {} != {}",
                    stored_msgs.len(),
                    conv.messages.len()
                )));
            }
        }
    }

    to_js_val(&GoldenWasmVerificationReport {
        index: env.index,
        slug: env.slug,
        category: env.category,
        seed: env.seed,
        wire_frame_count: wire_frames.len(),
        conversation_count: conversations.len(),
        message_count: total_messages,
        open_device_count,
        tls_artifacts_decoded,
        wire_digest_blake3: computed_wire_blake3,
        post_state_blake3: computed_post_blake3,
    })
}

#[wasm_bindgen]
pub struct WasmQrRendezvousInitiator {
    inner: RefCell<Option<catbird_mls::client::qr_rendezvous::QrRendezvousInitiator>>,
}

#[wasm_bindgen]
impl WasmQrRendezvousInitiator {
    #[wasm_bindgen(constructor)]
    pub fn start(
        jkt_new: String,
        client_id: Option<String>,
        device_label: Option<String>,
    ) -> Result<WasmQrRendezvousInitiator, JsValue> {
        let init = catbird_mls::client::qr_rendezvous::QrRendezvousInitiator::start(
            &jkt_new,
            client_id.as_deref(),
            device_label.as_deref(),
        )
        .map_err(mls_to_js_err)?;
        Ok(Self {
            inner: RefCell::new(Some(init)),
        })
    }

    #[wasm_bindgen(js_name = offerBytes)]
    pub fn offer_bytes(&self) -> Result<Vec<u8>, JsValue> {
        let guard = self.inner.borrow();
        let init = guard
            .as_ref()
            .ok_or_else(|| JsValue::from_str("QR rendezvous initiator already consumed"))?;
        Ok(init.offer_bytes.clone())
    }

    #[wasm_bindgen(js_name = qrPayloadJson)]
    pub fn qr_payload_json(&self, channel_url: String) -> Result<String, JsValue> {
        let guard = self.inner.borrow();
        let init = guard
            .as_ref()
            .ok_or_else(|| JsValue::from_str("QR rendezvous initiator already consumed"))?;
        init.qr_payload(&channel_url)
            .and_then(|p| p.to_qr_json())
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = acceptKemReply)]
    pub fn accept_kem_reply(&self, kem_accept_bytes: &[u8]) -> Result<String, JsValue> {
        let mut guard = self.inner.borrow_mut();
        let init = guard
            .as_mut()
            .ok_or_else(|| JsValue::from_str("QR rendezvous initiator already consumed"))?;
        init.accept_kem_reply(kem_accept_bytes)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = finishHandoff)]
    pub fn finish_handoff(&self, handoff_frame_bytes: &[u8]) -> Result<JsValue, JsValue> {
        let mut guard = self.inner.borrow_mut();
        let init = guard
            .take()
            .ok_or_else(|| JsValue::from_str("QR rendezvous initiator already consumed"))?;
        let bundle = init
            .finish_handoff(handoff_frame_bytes)
            .map_err(mls_to_js_err)?;
        to_js_val(&bundle)
    }
}

#[wasm_bindgen]
pub struct WasmQrRendezvousResponder {
    inner: RefCell<Option<catbird_mls::client::qr_rendezvous::QrRendezvousResponder>>,
}

#[wasm_bindgen]
impl WasmQrRendezvousResponder {
    #[wasm_bindgen(constructor)]
    pub fn accept_offer(
        qr_json: String,
        offer_bytes: &[u8],
    ) -> Result<WasmQrRendezvousResponder, JsValue> {
        let qr = catbird_mls::client::qr_rendezvous::QrRendezvousQrPayload::from_qr_json(&qr_json)
            .map_err(mls_to_js_err)?;
        let resp = catbird_mls::client::qr_rendezvous::QrRendezvousResponder::accept_offer(
            &qr,
            offer_bytes,
        )
        .map_err(mls_to_js_err)?;
        Ok(Self {
            inner: RefCell::new(Some(resp)),
        })
    }

    #[wasm_bindgen(js_name = kemAcceptBytes)]
    pub fn kem_accept_bytes(&self) -> Result<Vec<u8>, JsValue> {
        let guard = self.inner.borrow();
        let resp = guard
            .as_ref()
            .ok_or_else(|| JsValue::from_str("QR rendezvous responder already consumed"))?;
        Ok(resp.kem_accept_bytes.clone())
    }

    #[wasm_bindgen(js_name = checkCode)]
    pub fn check_code(&self) -> Result<String, JsValue> {
        let guard = self.inner.borrow();
        let resp = guard
            .as_ref()
            .ok_or_else(|| JsValue::from_str("QR rendezvous responder already consumed"))?;
        Ok(resp.check_code().to_owned())
    }

    #[wasm_bindgen(js_name = requestedJkt)]
    pub fn requested_jkt(&self) -> Result<String, JsValue> {
        let guard = self.inner.borrow();
        let resp = guard
            .as_ref()
            .ok_or_else(|| JsValue::from_str("QR rendezvous responder already consumed"))?;
        Ok(resp.offer.jkt_new.clone())
    }

    #[wasm_bindgen(js_name = deviceLabel)]
    pub fn device_label(&self) -> Result<Option<String>, JsValue> {
        let guard = self.inner.borrow();
        let resp = guard
            .as_ref()
            .ok_or_else(|| JsValue::from_str("QR rendezvous responder already consumed"))?;
        Ok(resp.offer.device_label.clone())
    }

    #[wasm_bindgen(js_name = sealConfirmedHandoff)]
    pub fn seal_confirmed_handoff(
        &self,
        entered_check_code: String,
        bundle_js: JsValue,
    ) -> Result<Vec<u8>, JsValue> {
        let bundle: catbird_mls::client::qr_rendezvous::RendezvousHandoffBundle =
            serde_wasm_bindgen::from_value(bundle_js)
                .map_err(|e| JsValue::from_str(&format!("invalid RendezvousHandoffBundle: {e}")))?;
        let mut guard = self.inner.borrow_mut();
        let resp = guard
            .take()
            .ok_or_else(|| JsValue::from_str("QR rendezvous responder already consumed"))?;
        resp.seal_confirmed_handoff(&entered_check_code, &bundle)
            .map_err(mls_to_js_err)
    }
}

#[wasm_bindgen(js_name = parseQrRendezvousPayload)]
pub fn wasm_parse_qr_rendezvous_payload(qr_json: String) -> Result<JsValue, JsValue> {
    let parsed = catbird_mls::client::qr_rendezvous::QrRendezvousQrPayload::from_qr_json(&qr_json)
        .map_err(mls_to_js_err)?;
    to_js_val(&parsed)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::rc::Rc;

    use js_sys::Function;
    use wasm_bindgen_test::wasm_bindgen_test;
    use zeroize::Zeroizing;

    use super::{
        CachedSpaceCredential, DidVerifyLocks, PooledServiceAuthToken, RoomSyncLocks,
        ServiceAuthTokenPool, WasmMlsClient, SERVICE_AUTH_TOKEN_MAX_AGE_MS,
    };
    use crate::wasm_auth::WasmAuthClient;
    use crate::wasm_util::{random_array, require_uuid_v4, uuid_v4};

    #[wasm_bindgen_test]
    fn uuid_v4_matching_is_spelling_independent() {
        assert_eq!(
            uuid_v4("00000000-0000-4000-8000-00000000E001"),
            uuid_v4("00000000-0000-4000-8000-00000000e001")
        );
        assert_eq!(
            uuid_v4("  00000000-0000-4000-8000-00000000e001  "),
            uuid_v4("00000000-0000-4000-8000-00000000e001")
        );
        assert!(uuid_v4("00000000-0000-1000-8000-00000000e001").is_none());
        assert!(uuid_v4("not-a-uuid").is_none());
    }

    #[wasm_bindgen_test]
    fn require_uuid_v4_reports_field_name_on_invalid_input() {
        let valid = require_uuid_v4("00000000-0000-4000-8000-00000000e001", "conversationId")
            .expect("valid UUIDv4");
        assert_eq!(
            valid.hyphenated().to_string(),
            "00000000-0000-4000-8000-00000000e001"
        );
        let err =
            require_uuid_v4("00000000-0000-1000-8000-00000000e001", "conversationId").unwrap_err();
        assert!(
            err.to_string().contains("conversationId must be a UUIDv4"),
            "unexpected error: {err}"
        );
    }

    #[wasm_bindgen_test]
    fn random_array_produces_non_trivial_entropy() {
        let a: [u8; 32] = random_array().expect("32-byte random array");
        let b: [u8; 32] = random_array().expect("second 32-byte random array");
        assert_ne!(a, [0u8; 32]);
        assert_ne!(b, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[wasm_bindgen_test]
    fn bind_petrel_auth_clears_cached_credentials_even_for_reused_handle() {
        let dummy_dispatch = Function::new_no_args("return null;");
        let auth = WasmAuthClient::new(
            None,
            None,
            None,
            None,
            dummy_dispatch.clone(),
            dummy_dispatch,
        )
        .expect("construct WasmAuthClient");

        let client = WasmMlsClient {
            account_did: "did:plc:alice123456789012345678".to_string(),
            account_did_hash: "0".repeat(64),
            device_id: "device-test-1".to_string(),
            home_ds_did: "did:web:chat.catbird.blue".to_string(),
            home_ds_endpoint: "https://chat.catbird.blue".to_string(),
            pds_endpoint: "https://bsky.social".to_string(),
            auth_token: RefCell::new(None),
            petrel_auth: RefCell::new(None),
            http: reqwest::Client::new(),
            db: None,
            pending_otc_initiator: RefCell::new(None),
            pending_otc_offer_digits: RefCell::new(None),
            room_sync: RoomSyncLocks::default(),
            did_verify_locks: DidVerifyLocks::default(),
            archive_flush: Rc::new(futures_util::lock::Mutex::new(())),
            recovery_changes: Rc::new(futures_util::lock::Mutex::new(())),
            epoch_roster_cache: RefCell::new(HashMap::new()),
            peer_floor_cache: Rc::new(RefCell::new(HashMap::new())),
            peer_floor_group_loads: Rc::new(Cell::new(0)),
            last_read_states: RefCell::new(HashMap::new()),
            service_auth_pool: Rc::new(RefCell::new(ServiceAuthTokenPool::default())),
            space_credential_cache: Rc::new(RefCell::new(HashMap::new())),
            pds_device_key_cache: Rc::new(RefCell::new(HashMap::new())),
            archive_gateway_generation: Rc::new(Cell::new(0)),
            archive_gateway: Rc::new(RefCell::new(None)),
            mailbox_session: Rc::new(futures_util::lock::Mutex::new(None)),
            platform_change_observer: Rc::new(RefCell::new(None)),
            reported_unrecognized_own_devices: Rc::new(RefCell::new(
                std::collections::BTreeSet::new(),
            )),
            local_state_was_reset: false,
            pending_erasure_db_path: None,
        };

        // Initial bind attaches the handle.
        client.bind_petrel_auth(&auth);
        let generation_after_first_bind = client.archive_gateway_generation.get();
        assert!(client
            .petrel_auth
            .borrow()
            .as_ref()
            .is_some_and(|cur| Rc::ptr_eq(cur, &auth.inner)));

        // Populate service_auth_pool (queued + in-flight) and space_credential_cache as would
        // happen during active chat.
        let (reserved, gen_before) = client.service_auth_pool.borrow_mut().reserve_warm_slots(
            "blue.catbird.chat.sendMessage",
            1,
            crate::wasm_client_sync::MAX_CONCURRENT_ROOM_TASKS,
            1_700_000_000_000,
        );
        assert_eq!(reserved, 1);
        assert!(client.service_auth_pool.borrow_mut().push(
            "blue.catbird.chat.sendMessage",
            PooledServiceAuthToken {
                scope_key: "did:web:chat.catbird.blue#atproto_mls".to_string(),
                token: Zeroizing::new("stale-service-jwt".to_string()),
                minted_at_ms: 1_700_000_000_000,
            },
            gen_before,
            crate::wasm_client_sync::MAX_CONCURRENT_ROOM_TASKS,
            1_700_000_000_000,
        ));
        client.space_credential_cache.borrow_mut().insert(
            (
                "at:space/did:plc:alice123456789012345678/blue.catbird.partridge.mailbox"
                    .to_string(),
                "did:plc:alice123456789012345678".to_string(),
                true,
            ),
            CachedSpaceCredential {
                jwt: Zeroizing::new("stale-space-jwt".to_string()),
                key_bytes: Zeroizing::new([0x42; 32]),
                expires_at: 1_800_000_000,
            },
        );

        // Re-binding the exact same WasmAuthClient handle after in-place OAuth re-auth must
        // still invalidate the service auth pool generation and clear space credentials,
        // archive gateway, and mailbox session.
        client.bind_petrel_auth(&auth);
        assert!(client
            .service_auth_pool
            .borrow_mut()
            .pop_valid(
                "blue.catbird.chat.sendMessage",
                "did:web:chat.catbird.blue#atproto_mls",
                1_700_000_000_000,
                SERVICE_AUTH_TOKEN_MAX_AGE_MS,
            )
            .is_none());
        assert_eq!(
            client
                .service_auth_pool
                .borrow()
                .in_flight_for("blue.catbird.chat.sendMessage"),
            0
        );
        assert!(!client.service_auth_pool.borrow_mut().push(
            "blue.catbird.chat.sendMessage",
            PooledServiceAuthToken {
                scope_key: "did:web:chat.catbird.blue#atproto_mls".to_string(),
                token: Zeroizing::new("late-in-flight-jwt".to_string()),
                minted_at_ms: 1_700_000_000_000,
            },
            gen_before,
            crate::wasm_client_sync::MAX_CONCURRENT_ROOM_TASKS,
            1_700_000_000_000,
        ));
        assert!(client.space_credential_cache.borrow().is_empty());
        assert_eq!(
            client.archive_gateway_generation.get(),
            generation_after_first_bind + 1
        );
        assert!(client.archive_gateway.borrow().is_none());
        assert!(client
            .mailbox_session
            .try_lock()
            .is_some_and(|guard| guard.is_none()));
        assert!(client
            .petrel_auth
            .borrow()
            .as_ref()
            .is_some_and(|cur| Rc::ptr_eq(cur, &auth.inner)));
    }
}

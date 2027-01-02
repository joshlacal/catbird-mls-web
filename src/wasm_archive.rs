//! Labyrinth Space archival, live `SessionDeps` lifecycle, Space attachments, `D-3` account
//! deletion, `D-4` OTC pairing, device management, and `readState` for
//! `WasmMlsClient`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::Arc;

use atproto_spaces::did_resolver::DidDocument;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine as _,
};
use futures_util::stream::{self, StreamExt as _};
use openmls::prelude::{GroupId, MlsGroup};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{signatures::Signer as _, OpenMlsProvider as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use catbird_mls::canonical_transport::{
    derive_key_id, CanonicalOperation, GatewayResponse, PreparedRequest,
};
use catbird_mls::client::deletion_authority::{
    self as deletion_authority, AppliedAccountDeletion, UnverifiedDeletionReason,
};
use catbird_mls::client::partridge_leaf_ext as floors;
use catbird_mls::client::{
    chat_wire, normalize_account_did, DeviceRevocationReport, LabyrinthBackupStatus,
    LabyrinthRevocationOutcome, LabyrinthRotationExclusion, MailboxReadStateRecord,
    OtcInitiatedPairing, OtcInitiatedSession, OtcPairingCompletion, OtcPairingPollOutcome,
    PeerRepinProposalInfo, PendingOtcSessionInfo, QueuedLabyrinthArchivePayload,
    RegisteredDeviceInfo, UploadedConversationAttachment,
};
use catbird_mls::labyrinth::session::{AuthorityResult, OrchestratorError};
use catbird_mls::labyrinth::session::{
    LocalConversationAuthority, LocalGroupSnapshot, LocalLeafKeys,
};
use catbird_mls::labyrinth::signer::LatchedTransportSigner;
use catbird_mls::labyrinth::space::{
    thread_placement_key, LabyrinthSpaceGateway, LabyrinthSpaceRequest, LabyrinthSpaceResponse,
    SpaceXrpcTransport, ThreadPlacement,
};
use catbird_mls::labyrinth::transport::{
    map_xrpc_error, MAX_LABYRINTH_XRPC_RESPONSE_BYTES, MAX_PDS_RECORD_BYTES,
};
use catbird_mls::labyrinth::write_auth::{read_headers, ReadClaim};
use catbird_mls::labyrinth::{
    ChatKeySigner, DsDirectoryStore, GatewayXrpcTransport, LabyrinthGateway, LabyrinthRequest,
    LabyrinthSession, PreparedAccountDeletion, SessionDeps, SignerFault, StateVault,
    XrpcTransportError,
};
use catbird_mls::messaging::receive::OriginalSenderArchiveAttestationEnvelope;
use catbird_mls::storage::driver_wasm::{WasmAccountDb, WasmSqlBackend};
use catbird_mls::storage::{
    ConversationRow, MessageRow, MutationJournalRow, OpenMlsKvProvider, OpenMlsKvStorage,
};
use catbird_mls::MLSError;
use catbird_mls::MLSMessagePayload;
use labyrinth::client::{Clock, CompositeDirectory, LoadedMessage};
use labyrinth::mailbox::EpochPublic;
use labyrinth::mek::{Mek, MekProvenance};
use labyrinth::records::{datetime_from_ms, nsid, MekDistribution};
use labyrinth::store::pds::{PdsDirectory, PublicRepoBackend};
use labyrinth::store::space::{SpaceRef, SpaceRpc as _};
use labyrinth::store::{MailboxDirectory, ThreadStore as _, TimeRange};

use crate::protocol::{
    collect_archive_candidate_conversation_ids, extract_recovery_methods_from_list_records,
    LabyrinthArchiveRestoreSummary, WasmLabyrinthRecoveryPresence,
};
use crate::sqlite_conn::SqliteConn;
use crate::wasm_archive_policy;
use crate::wasm_archive_space::{VerifiedArchiveInventory, WASM_UNAUTHENTICATED_DENIAL};
use crate::wasm_client::{now_ms, CachedGroupPartridgeFloors, WasmMlsClient};

const APPLY_WRITES: &str = "/xrpc/com.atproto.space.applyWrites";
const MAILBOX_KEYS_RELAY: &str = "blue.catbird.partridge.getMailboxKeysRecord";
const PENDING_ARCHIVE_ACTIVATION_REFRESH: &str = "labyrinth_pending_device_activation_refresh";
const RECOVERY_GENERATION_HIGH_WATER: &str = "recovery_generation_high_water";
const MAX_CONCURRENT_PEER_RESOLUTIONS: usize = 6;
const MAX_CONCURRENT_POST_FLUSH_ACKS: usize = 6;
const MAX_PEER_FLOOR_CACHE_ENTRIES: usize = 512;
/// Removals that were started but whose backup key change is not known to be done, as device ID
/// to hex chat public key.
const UNFINISHED_DEVICE_REMOVALS: &str = "web.unfinished_device_removals";
/// `(consecutive failures, time of the last pass)` of the background archive upkeep.
const ARCHIVE_UPKEEP_STATE: &str = "archive_upkeep";
const ARCHIVE_UPKEEP_INTERVAL_MS: i64 = 10 * 60 * 1000;
const ARCHIVE_UPKEEP_BACKOFF_BASE_MS: i64 = 30 * 1000;
const ARCHIVE_UPKEEP_BACKOFF_MAX_MS: i64 = 5 * 60 * 1000;
/// `Number.MAX_SAFE_INTEGER`. Exports return integers as JavaScript numbers, and serialization
/// fails above this.
const MAX_JS_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// A random starting point, so a receipt that outlives a local reset cannot match a new code. It
/// is below 2^52, which leaves room to count up within [`MAX_JS_SAFE_INTEGER`].
fn new_recovery_generation() -> u64 {
    ((uuid::Uuid::new_v4().as_u128() as u64) >> 12).max(1)
}

/// Shared session, gateway, directory, signer, and space context for archiving a group batch.
struct ArchiveGroupContext<'a> {
    session_token: &'a str,
    gateway: &'a Arc<WebArchiveGateway>,
    directory: &'a CompositeDirectory,
    signer: &'a Arc<WebArchiveSigner>,
    space: &'a str,
}

/// The enrolled chat device key: Labyrinth transport key and request signer (`[CB-3]`).
pub(crate) struct WebArchiveSigner {
    pub(crate) keys: SignatureKeyPair,
    pub(crate) public: [u8; 32],
}

impl ChatKeySigner for WebArchiveSigner {
    fn public_key(&self) -> [u8; 32] {
        self.public
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], String> {
        self.keys
            .sign(msg)
            .map_err(|e| format!("archive signer: {e:?}"))?
            .try_into()
            .map_err(|_| "archive signature is not 64 bytes".into())
    }
}

struct WasmArchiveClock;

struct RevocationStatusUpdate<'a> {
    target_device_id: &'a str,
    new_epoch_seq: Option<u64>,
    rotation_exclusions: Option<Vec<LabyrinthRotationExclusion>>,
    has_rekeyed_passkeys: bool,
    prior_needs_attention: bool,
    has_rekeyed_recovery_code: bool,
    recovery_generation: u64,
}

impl Clock for WasmArchiveClock {
    fn now_ms(&self) -> u64 {
        now_ms().max(0) as u64
    }
}

struct WasmArchiveVault {
    db: WasmAccountDb<Rc<SqliteConn>>,
    namespace: &'static str,
}

impl WasmArchiveVault {
    fn state_key(&self, key: &str) -> String {
        format!("{}:{key}", self.namespace)
    }
}

impl StateVault for WasmArchiveVault {
    fn load(&self, key: &str) -> Result<Option<Vec<u8>>, MLSError> {
        self.db.backend().get_labyrinth_state(&self.state_key(key))
    }

    fn compare_exchange(
        &self,
        key: &str,
        expected: Option<&[u8]>,
        next: &[u8],
    ) -> Result<bool, MLSError> {
        let full = self.state_key(key);
        let ts = now_ms();
        self.db.write_tx(|tx| {
            let current = Zeroizing::new(tx.get_labyrinth_state(&full)?);
            if current.as_deref() != expected {
                return Ok(false);
            }
            tx.put_labyrinth_state(&full, next, ts)?;
            Ok(true)
        })
    }

    fn delete(&self, key: &str) -> Result<(), MLSError> {
        let full = self.state_key(key);
        self.db.write_tx(|tx| tx.delete_labyrinth_state_key(&full))
    }
}

struct PreverifiedConversationDeletions {
    state: Option<Value>,
    deleted_dids: BTreeMap<String, u64>,
    verified_entries: BTreeSet<(String, i64)>,
}

struct ReusableMailboxSession<'a> {
    guard: futures_util::lock::MutexGuard<'a, Option<crate::wasm_client::CachedMailboxSession>>,
    generation_cell: &'a std::cell::Cell<u64>,
    generation: u64,
}

impl ReusableMailboxSession<'_> {
    fn session(&mut self) -> &mut LabyrinthSession {
        &mut self
            .guard
            .as_mut()
            .expect("mailbox session populated before guard creation")
            .session
    }

    fn finish<T>(mut self, result: Result<T, MLSError>) -> Result<T, MLSError> {
        if result.is_err() || self.generation_cell.get() != self.generation {
            *self.guard = None;
        }
        result
    }
}

const MAX_GET_BLOCKS_CIDS_PER_REQUEST: usize = 32;
const MAX_CONCURRENT_SENDER_PROOFS: usize = 6;

/// Labyrinth directory + Space adapter over this account's PDS and home `mls-ds`, mirroring
/// native `NativeArchiveGateway`.
pub(crate) struct WebArchiveGateway {
    pub(crate) client: WasmMlsClient,
    pub(crate) db: WasmAccountDb<Rc<SqliteConn>>,
    pub(crate) session_token: Zeroizing<String>,
    pub(crate) device_id: String,
    pub(crate) signer: Arc<WebArchiveSigner>,
    pub(crate) verified_inventories: RefCell<BTreeMap<String, VerifiedArchiveInventory>>,
}

impl WebArchiveGateway {
    async fn send(request: reqwest::RequestBuilder) -> Result<GatewayResponse, String> {
        let out = super::wasm_client_sync::send_bounded_http(
            request,
            MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await?;
        Ok(GatewayResponse {
            status: out.status,
            content_type: out.content_type,
            body: out.body,
        })
    }

    /// `{home DS}{path}` under a service-auth token bound to `nsid`.
    async fn ds(
        &self,
        nsid: &str,
        method: &str,
        path: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<GatewayResponse, String> {
        let token = self
            .client
            .mint_ds_auth_token(&self.session_token, nsid)
            .await
            .map_err(|e| e.to_string())?;
        let http_method =
            reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
        let url = format!("{}{path}", self.client.ds_base());
        let mut request = self
            .client
            .http
            .request(http_method, &url)
            .bearer_auth(token);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body);
        }
        Self::send(request).await
    }

    async fn verify_peer_mailbox_keys_car_proof(
        &self,
        did: &str,
        rkey: &str,
        response: &Value,
        expected_cid: &str,
    ) -> labyrinth::Result<()> {
        let doc_bytes = self
            .client
            .resolve_did_document(&self.session_token, did)
            .await
            .map_err(|error| labyrinth::Error::Backend(error.to_string()))?
            .ok_or(labyrinth::Error::Malformed(
                "mailboxKeys DID document missing",
            ))?;
        let doc = DidDocument::parse_json(did, &doc_bytes)
            .map_err(|_| labyrinth::Error::Malformed("mailboxKeys DID document"))?;
        let atproto_key = doc
            .atproto_key
            .as_ref()
            .and_then(crate::wasm_util::repo_signing_key)
            .ok_or(labyrinth::Error::Malformed(
                "mailboxKeys #atproto key missing",
            ))?;
        let inline_proof = response.get("proof").and_then(|p| {
            p.as_str()
                .or_else(|| p.get("$bytes").and_then(Value::as_str))
        });
        let car_bytes = if let Some(b64) = inline_proof {
            STANDARD
                .decode(b64)
                .or_else(|_| STANDARD_NO_PAD.decode(b64))
                .map_err(|_| labyrinth::Error::Malformed("mailboxKeys inline CAR proof"))?
        } else {
            let pds = doc
                .pds_endpoint()
                .map_err(|e| labyrinth::Error::Backend(e.to_string()))?
                .trim_end_matches('/');
            let url = format!(
                "{pds}/xrpc/com.atproto.sync.getRecord?did={}&collection={}&rkey={}",
                chat_wire::urlencode_form_component(did),
                nsid::MAILBOX_KEYS,
                chat_wire::urlencode_form_component(rkey),
            );
            let resp = Self::send(self.client.http.get(url))
                .await
                .map_err(labyrinth::Error::Backend)?;
            if resp.status != 200 {
                return Err(labyrinth::Error::BadSignature);
            }
            resp.body
        };
        if car_bytes.len() > deletion_authority::MAX_REVOCATION_PROOF_BYTES {
            return Err(labyrinth::Error::Backend(
                "mailboxKeys CAR proof exceeds byte limit".into(),
            ));
        }
        let record_val = response
            .get("value")
            .ok_or(labyrinth::Error::Malformed("getRecord missing value"))?;
        let (_, rev) = catbird_mls::labyrinth::repo_proof::verify_car_record_json_match_with_rev(
            &car_bytes,
            did,
            nsid::MAILBOX_KEYS,
            rkey,
            Some(expected_cid),
            record_val,
            &atproto_key,
        )
        .map_err(|_| labyrinth::Error::BadSignature)?;
        self.client
            .observe_pds_repo_rev_floor_wasm(did, &rev, &format!("mailboxKeys `{did}/{rkey}`"))
            .map_err(|error| labyrinth::Error::Backend(error.to_string()))
    }
}

#[async_trait::async_trait(?Send)]
impl LabyrinthGateway for WebArchiveGateway {
    async fn submit_labyrinth(&self, request: LabyrinthRequest) -> Result<GatewayResponse, String> {
        self.ds(
            &request.nsid,
            &request.method,
            &request.path,
            request.headers,
            request.body,
        )
        .await
    }

    async fn submit_canonical(
        &self,
        request: PreparedRequest,
        extra_headers: Vec<(String, String)>,
    ) -> Result<GatewayResponse, String> {
        let nsid = request.operation.nsid();
        let mut query: Vec<&str> = request
            .path
            .split_once('?')
            .map(|(_, query)| query.split('&').collect())
            .unwrap_or_default();
        query.sort_unstable();
        let mut headers: Vec<(String, String)> = chat_wire::build_chat_read_headers(
            nsid,
            &query.join("&"),
            &self.client.account_did,
            &self.device_id,
            &self.signer.keys,
            now_ms(),
        )
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|header| (header.name, header.value))
        .collect();
        headers.extend(extra_headers);
        self.ds(nsid, &request.method, &request.path, headers, request.body)
            .await
    }

    async fn resolve_did_document(&self, did: &str) -> Result<Option<Vec<u8>>, String> {
        self.client
            .resolve_did_document(&self.session_token, did)
            .await
            .map_err(|e| e.to_string())
    }
}

#[async_trait::async_trait(?Send)]
impl LabyrinthSpaceGateway for WebArchiveGateway {
    async fn submit_space(
        &self,
        request: LabyrinthSpaceRequest,
    ) -> Result<GatewayResponse, String> {
        let resp = self.execute_authenticated_space(request).await?;
        Ok(GatewayResponse {
            status: resp.status,
            content_type: resp.content_type,
            body: resp.body,
        })
    }

    async fn submit_space_with_headers(
        &self,
        request: LabyrinthSpaceRequest,
    ) -> Result<LabyrinthSpaceResponse, String> {
        self.execute_authenticated_space(request).await
    }
    fn authenticates_responses(&self) -> bool {
        true
    }
}

#[async_trait::async_trait(?Send)]
impl PublicRepoBackend for WebArchiveGateway {
    async fn put_mailbox_keys(
        &self,
        did: &str,
        rkey: &str,
        record: &[u8],
        swap_cid: Option<&str>,
    ) -> labyrinth::Result<String> {
        if did != self.client.account_did {
            return Err(labyrinth::Error::Forbidden);
        }
        if record.len() > MAX_PDS_RECORD_BYTES {
            return Err(labyrinth::Error::Backend(format!(
                "PDS record exceeds {MAX_PDS_RECORD_BYTES} byte limit ({} bytes)",
                record.len()
            )));
        }
        let record_val: Value = serde_json::from_slice(record)
            .map_err(|_| labyrinth::Error::Malformed("mailboxKeys JSON"))?;
        let mut body = json!({
            "repo": did,
            "collection": nsid::MAILBOX_KEYS,
            "rkey": rkey,
            "record": record_val,
        });
        // Only the `self` pointer is ever overwritten. Per-epoch snapshots are written once
        // via `createRecord` because the production gateway forbids `putRecord` on non-`self`
        // `mailboxKeys` rkeys (`Y-6` / `B4`).
        let method = if rkey == labyrinth::store::pds::SELF_RKEY {
            if let Some(cid) = swap_cid {
                body["swapRecord"] = json!(cid);
            }
            "com.atproto.repo.putRecord"
        } else {
            if swap_cid.is_some() {
                return Err(labyrinth::Error::Malformed(
                    "mailboxKeys epoch snapshots are create-only",
                ));
            }
            "com.atproto.repo.createRecord"
        };
        let payload =
            serde_json::to_vec(&body).map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
        let (status, resp_bytes) = self
            .client
            .pds_post_json(&self.session_token, &format!("/xrpc/{method}"), payload)
            .await
            .map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
        let parsed: Option<Value> = serde_json::from_slice(&resp_bytes).ok();
        if !(200..300).contains(&status) {
            let err = XrpcTransportError {
                status,
                error: parsed
                    .as_ref()
                    .and_then(|v| v["error"].as_str())
                    .map(str::to_owned),
                message: parsed
                    .as_ref()
                    .and_then(|v| v["message"].as_str())
                    .map(str::to_owned),
            };
            return Err(map_xrpc_error(err));
        }
        let json = parsed.ok_or(labyrinth::Error::Malformed("mailboxKeys write JSON"))?;
        json["cid"]
            .as_str()
            .filter(|cid| !cid.is_empty())
            .map(str::to_owned)
            .ok_or(labyrinth::Error::Malformed("mailboxKeys write missing CID"))
    }

    async fn get_mailbox_keys(
        &self,
        did: &str,
        rkey: &str,
    ) -> labyrinth::Result<Option<(Vec<u8>, String)>> {
        let enc = chat_wire::urlencode_form_component;
        if did == self.client.account_did {
            let path = format!(
                "/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
                enc(did),
                nsid::MAILBOX_KEYS,
                enc(rkey),
            );
            let (status, content_type, body) = self
                .client
                .pds_get(&self.session_token, &path)
                .await
                .map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
            let response = GatewayResponse {
                status,
                content_type,
                body,
            };
            return mailbox_keys_record_with_json(response, did, rkey)
                .map(|opt| opt.map(|(pair, _)| pair));
        }

        let query = format!("did={}&rkey={}", enc(did), enc(rkey));
        let now = now_ms();
        let mut headers: Vec<(String, String)> = chat_wire::build_chat_read_headers(
            MAILBOX_KEYS_RELAY,
            &query,
            &self.client.account_did,
            &self.device_id,
            &self.signer.keys,
            now,
        )
        .map_err(|e| labyrinth::Error::Backend(e.to_string()))?
        .into_iter()
        .map(|header| (header.name, header.value))
        .collect();
        let claim = ReadClaim::new(
            MAILBOX_KEYS_RELAY,
            &[("did", did.to_owned()), ("rkey", rkey.to_owned())],
            &self.client.account_did,
            &self.device_id,
            now.max(0) as u64,
        )
        .to_json();
        let signature = self
            .signer
            .sign(&ReadClaim::signing_input(&claim))
            .map_err(labyrinth::Error::Backend)?;
        headers.extend(read_headers(&claim, &signature));
        let path = format!("/xrpc/{MAILBOX_KEYS_RELAY}?{query}");
        let response = self
            .ds(MAILBOX_KEYS_RELAY, "GET", &path, headers, None)
            .await
            .map_err(labyrinth::Error::Backend)?;
        let Some(((bytes, cid), raw_json)) = mailbox_keys_record_with_json(response, did, rkey)?
        else {
            return Ok(None);
        };
        self.verify_peer_mailbox_keys_car_proof(did, rkey, &raw_json, &cid)
            .await?;
        Ok(Some((bytes, cid)))
    }

    async fn delete_all_mailbox_keys(&self, did: &str) -> labyrinth::Result<()> {
        if did != self.client.account_did {
            return Err(labyrinth::Error::Forbidden);
        }
        let enc = chat_wire::urlencode_form_component;
        let prefix = format!("at://{did}/{}/", nsid::MAILBOX_KEYS);
        let mut cursor: Option<String> = None;
        let mut seen = BTreeSet::new();
        loop {
            let mut path = format!(
                "/xrpc/com.atproto.repo.listRecords?repo={}&collection={}&limit=100",
                enc(did),
                nsid::MAILBOX_KEYS,
            );
            if let Some(ref cur) = cursor {
                path.push_str(&format!("&cursor={}", enc(cur)));
            }
            let (status, content_type, body) = self
                .client
                .pds_get(&self.session_token, &path)
                .await
                .map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
            let resp = GatewayResponse {
                status,
                content_type,
                body,
            };
            if matches!(resp.status, 400 | 404)
                && serde_json::from_slice::<Value>(&resp.body)
                    .ok()
                    .and_then(|v| v["error"].as_str().map(str::to_owned))
                    .as_deref()
                    == Some("RecordNotFound")
            {
                break;
            }
            if !(200..300).contains(&resp.status) {
                let parsed: Option<Value> = serde_json::from_slice(&resp.body).ok();
                return Err(map_xrpc_error(XrpcTransportError {
                    status: resp.status,
                    error: parsed
                        .as_ref()
                        .and_then(|v| v["error"].as_str())
                        .map(str::to_owned),
                    message: parsed
                        .as_ref()
                        .and_then(|v| v["message"].as_str())
                        .map(str::to_owned),
                }));
            }
            let page: Value = serde_json::from_slice(&resp.body)
                .map_err(|_| labyrinth::Error::Malformed("listRecords JSON"))?;
            let records = page["records"]
                .as_array()
                .ok_or(labyrinth::Error::Malformed("listRecords missing records"))?;
            for record in records {
                let uri = record["uri"]
                    .as_str()
                    .ok_or(labyrinth::Error::Malformed("mailboxKeys URI"))?;
                let rkey = uri
                    .strip_prefix(&prefix)
                    .filter(|key| !key.is_empty() && !key.contains('/'))
                    .ok_or(labyrinth::Error::Malformed("mailboxKeys URI binding"))?;
                let cid = record["cid"]
                    .as_str()
                    .ok_or(labyrinth::Error::Malformed("mailboxKeys CID"))?;
                let del_body = serde_json::to_vec(&json!({
                    "repo": did,
                    "collection": nsid::MAILBOX_KEYS,
                    "rkey": rkey,
                    "swapRecord": cid,
                }))
                .map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
                let (del_status, del_bytes) = self
                    .client
                    .pds_post_json(
                        &self.session_token,
                        "/xrpc/com.atproto.repo.deleteRecord",
                        del_body,
                    )
                    .await
                    .map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
                if !(200..300).contains(&del_status) {
                    let parsed: Option<Value> = serde_json::from_slice(&del_bytes).ok();
                    return Err(map_xrpc_error(XrpcTransportError {
                        status: del_status,
                        error: parsed
                            .as_ref()
                            .and_then(|v| v["error"].as_str())
                            .map(str::to_owned),
                        message: parsed
                            .as_ref()
                            .and_then(|v| v["message"].as_str())
                            .map(str::to_owned),
                    }));
                }
            }
            match page["cursor"].as_str().filter(|s| !s.is_empty()) {
                Some(next) if !records.is_empty() && seen.insert(next.to_owned()) => {
                    cursor = Some(next.to_owned());
                }
                _ => break,
            }
        }
        Ok(())
    }
}

struct WasmLocalConversationAuthority {
    client: WasmMlsClient,
    db: WasmAccountDb<Rc<SqliteConn>>,
    session_token: Zeroizing<String>,
    tombstoned_pds_dids: std::sync::Mutex<BTreeSet<String>>,
    preverified_deleted_dids: BTreeMap<String, u64>,
}

impl WasmLocalConversationAuthority {
    fn is_pds_repo_tombstoned_sync(&self, did: &str) -> bool {
        self.tombstoned_pds_dids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(did)
    }

    fn verified_deleted_ms_sync(&self, did: &str) -> AuthorityResult<Option<u64>> {
        let key = deletion_authority::verified_deleted_account_key(did);
        let db_ms = self
            .db
            .backend()
            .get_account_meta(&key)
            .map_err(OrchestratorError::Mls)?
            .and_then(|raw| raw.parse::<i64>().ok())
            .map(|ms| u64::try_from(ms.max(0)).unwrap_or(0));
        let pre_ms = self.preverified_deleted_dids.get(did).copied();
        Ok(match (db_ms, pre_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        })
    }

    fn group_view(
        &self,
        conversation_id: &str,
    ) -> AuthorityResult<Option<(Vec<u8>, u64, i64, Vec<(String, Vec<u8>)>)>> {
        let backend = self.db.backend();
        let Some(convo) = backend
            .get_conversation(conversation_id)
            .map_err(OrchestratorError::Mls)?
        else {
            return Ok(None);
        };
        let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(backend))
            .map_err(OrchestratorError::Mls)?;
        let Some(group) = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
            .map_err(|e| {
                OrchestratorError::Mls(MLSError::Internal(format!("load group: {e:?}")))
            })?
        else {
            return Ok(None);
        };
        let mut leaves = Vec::new();
        for member in group.members() {
            let identity = std::str::from_utf8(member.credential.serialized_content())
                .map_err(|_| OrchestratorError::Credential("non-UTF8 MLS credential".into()))?;
            let (did, _) = identity
                .split_once('#')
                .filter(|(d, dev)| d.starts_with("did:") && !dev.is_empty())
                .ok_or_else(|| OrchestratorError::Credential("unscoped MLS credential".into()))?;
            leaves.push((did.to_owned(), member.signature_key));
        }
        Ok(Some((
            convo.group_id,
            group.epoch().as_u64(),
            convo.last_seq,
            leaves,
        )))
    }

    async fn fetch_pds_device_and_revocation_keys_for_did(
        &self,
        did: &str,
    ) -> AuthorityResult<PdsDeviceFetchOutcome> {
        if self
            .client
            .resolve_did_document(&self.session_token, did)
            .await
            .map_err(OrchestratorError::Mls)?
            .is_none()
        {
            return Ok(PdsDeviceFetchOutcome::UnavailableOrTombstoned);
        }
        let (found, tombstoned) = self
            .client
            .fetch_pds_device_and_revocation_keys_or_tombstone_via_pds(
                &self.session_token,
                did,
                true,
            )
            .await
            .map_err(OrchestratorError::Mls)?;
        if tombstoned {
            self.tombstoned_pds_dids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(did.to_owned());
            return Ok(PdsDeviceFetchOutcome::UnavailableOrTombstoned);
        }
        Ok(PdsDeviceFetchOutcome::Fetched(found))
    }
}

enum PdsDeviceFetchOutcome {
    UnavailableOrTombstoned,
    Fetched(Option<(Vec<(String, Vec<u8>)>, Vec<([u8; 32], u64)>)>),
}

#[async_trait::async_trait(?Send)]
impl LocalConversationAuthority for WasmLocalConversationAuthority {
    async fn current_group_snapshot(
        &self,
        conversation_id: &str,
        queued_group_id_hex: Option<&str>,
    ) -> AuthorityResult<Option<LocalGroupSnapshot>> {
        let Some((group_id, epoch, _, leaves)) = self.group_view(conversation_id)? else {
            return Ok(None);
        };
        let group_id_hex = hex::encode(group_id);
        if queued_group_id_hex.is_some_and(|expected| expected != group_id_hex) {
            return Ok(None);
        }
        let mut member_dids: Vec<String> = leaves.into_iter().map(|(d, _)| d).collect();
        member_dids.sort();
        member_dids.dedup();
        Ok(Some(LocalGroupSnapshot {
            group_id_hex,
            epoch,
            member_dids,
        }))
    }

    async fn leaf_keys(
        &self,
        conversation_id: &str,
        did: &str,
    ) -> AuthorityResult<Option<LocalLeafKeys>> {
        let Some((_, _, applied, leaves)) = self.group_view(conversation_id)? else {
            return Ok(None);
        };
        let applied_chat_seq = u64::try_from(applied).unwrap_or(0);
        if applied_chat_seq == 0
            || !leaves
                .iter()
                .any(|(member, _)| *member == self.client.account_did)
        {
            return Ok(None);
        }
        let keys = leaves
            .into_iter()
            .filter(|(member, _)| member == did)
            .map(|(_, key)| {
                <[u8; 32]>::try_from(key.as_slice()).map_err(|_| {
                    OrchestratorError::Credential("MLS leaf signing key is not Ed25519".into())
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(LocalLeafKeys {
            applied_chat_seq,
            keys,
        }))
    }

    async fn authorized_chat_device_keys(
        &self,
        did: &str,
    ) -> AuthorityResult<Option<Vec<[u8; 32]>>> {
        if did == self.client.account_did {
            return Ok(None);
        }
        let PdsDeviceFetchOutcome::Fetched(found) = self
            .fetch_pds_device_and_revocation_keys_for_did(did)
            .await?
        else {
            return Ok(None);
        };
        let Some((pairs, revoked)) = found else {
            if self.is_pds_repo_tombstoned_sync(did)
                || self.verified_deleted_ms_sync(did)?.is_some()
            {
                return Ok(None);
            }
            return Err(OrchestratorError::Credential(format!(
                "peer PDS holds zero valid chat.device records for `{did}`"
            )));
        };
        if pairs.is_empty() && revoked.is_empty() {
            if self.is_pds_repo_tombstoned_sync(did)
                || self.verified_deleted_ms_sync(did)?.is_some()
            {
                return Ok(None);
            }
            return Err(OrchestratorError::Credential(format!(
                "peer PDS holds zero valid chat.device records for `{did}`"
            )));
        }
        let mut out = Vec::with_capacity(pairs.len());
        for (_, pk) in pairs {
            if let Ok(key) = <[u8; 32]>::try_from(pk.as_slice()) {
                out.push(key);
            }
        }
        Ok(Some(out))
    }

    async fn revoked_chat_device_keys(&self, did: &str) -> AuthorityResult<Vec<[u8; 32]>> {
        Ok(self
            .revoked_chat_device_keys_with_times(did)
            .await?
            .into_iter()
            .map(|(k, _)| k)
            .collect())
    }

    async fn revoked_chat_device_keys_with_times(
        &self,
        did: &str,
    ) -> AuthorityResult<Vec<([u8; 32], u64)>> {
        let PdsDeviceFetchOutcome::Fetched(found) = self
            .fetch_pds_device_and_revocation_keys_for_did(did)
            .await?
        else {
            return Ok(Vec::new());
        };
        if let Some((_, revoked)) = found {
            return Ok(revoked);
        }
        if did == self.client.account_did
            || self.is_pds_repo_tombstoned_sync(did)
            || self.verified_deleted_ms_sync(did)?.is_some()
        {
            return Ok(Vec::new());
        }
        Err(OrchestratorError::Credential(format!(
            "peer PDS holds zero valid chat.device records for `{did}`"
        )))
    }

    async fn verify_peer_mailbox_key_floor(
        &self,
        did: &str,
        fetched: &EpochPublic,
        fetched_genesis_id: Option<[u8; 16]>,
    ) -> labyrinth::Result<()> {
        self.client
            .check_mailbox_floor(did, fetched, fetched_genesis_id)
    }

    async fn shared_group_leaf_keys(&self, did: &str) -> AuthorityResult<Option<Vec<[u8; 32]>>> {
        if did == self.client.account_did {
            return Ok(None);
        }
        let convos = self
            .db
            .backend()
            .all_conversation_ids()
            .map_err(OrchestratorError::Mls)?;
        let mut shared = BTreeSet::new();
        let mut saw_live_shared_group = false;
        for convo in convos {
            let Some((_, _, applied, leaves)) = self.group_view(&convo)? else {
                continue;
            };
            if applied <= 0 || !leaves.iter().any(|(m, _)| *m == self.client.account_did) {
                continue;
            }
            let mut peer_present = false;
            for (member, key) in leaves {
                if member == did {
                    peer_present = true;
                    let k: [u8; 32] = key.as_slice().try_into().map_err(|_| {
                        OrchestratorError::Credential("MLS leaf signing key is not Ed25519".into())
                    })?;
                    shared.insert(k);
                }
            }
            if peer_present {
                saw_live_shared_group = true;
            }
        }
        if !saw_live_shared_group {
            return Ok(None);
        }
        Ok(Some(shared.into_iter().collect()))
    }

    async fn verified_deleted_account_ms(&self, did: &str) -> AuthorityResult<Option<u64>> {
        self.verified_deleted_ms_sync(did)
    }

    async fn is_pds_repo_tombstoned(&self, did: &str) -> AuthorityResult<bool> {
        Ok(self.is_pds_repo_tombstoned_sync(did))
    }
}

/// A `getRecord` answer for `at://{did}/mailboxKeys/{rkey}` with native
/// `parse_mailbox_keys_record`'s URI, CID and size checks; `RecordNotFound` is `None`.
fn mailbox_keys_record_with_json(
    response: GatewayResponse,
    did: &str,
    rkey: &str,
) -> labyrinth::Result<Option<((Vec<u8>, String), Value)>> {
    if response.body.len() > MAX_LABYRINTH_XRPC_RESPONSE_BYTES {
        return Err(labyrinth::Error::Backend(format!(
            "mailboxKeys response exceeds {MAX_LABYRINTH_XRPC_RESPONSE_BYTES} bytes"
        )));
    }
    let json: Option<Value> = serde_json::from_slice(&response.body).ok();
    if !(200..300).contains(&response.status) {
        let field = |key: &str| {
            json.as_ref()
                .and_then(|v| v[key].as_str())
                .map(str::to_owned)
        };
        let error = XrpcTransportError {
            status: response.status,
            error: field("error"),
            message: field("message"),
        };
        if matches!(error.status, 400 | 404) && error.error.as_deref() == Some("RecordNotFound") {
            return Ok(None);
        }
        return Err(map_xrpc_error(error));
    }
    let json = json.ok_or(labyrinth::Error::Malformed("mailboxKeys getRecord JSON"))?;
    let uri = format!("at://{did}/{}/{rkey}", nsid::MAILBOX_KEYS);
    if json["uri"].as_str() != Some(uri.as_str()) {
        return Err(labyrinth::Error::Malformed("mailboxKeys relay URI binding"));
    }
    let cid = json["cid"]
        .as_str()
        .filter(|cid| !cid.is_empty())
        .ok_or(labyrinth::Error::Malformed("getRecord missing CID"))?
        .to_owned();
    let value = json
        .get("value")
        .ok_or(labyrinth::Error::Malformed("getRecord missing value"))?;
    let bytes = serde_json::to_vec(value).map_err(|e| labyrinth::Error::Backend(e.to_string()))?;
    if bytes.len() > MAX_PDS_RECORD_BYTES {
        return Err(labyrinth::Error::Backend(format!(
            "PDS record exceeds {MAX_PDS_RECORD_BYTES} byte limit ({} bytes)",
            bytes.len()
        )));
    }
    Ok(Some(((bytes, cid), json)))
}

fn wasm_archive_error(error: OrchestratorError) -> MLSError {
    let message = error.to_string();
    if message.contains(WASM_UNAUTHENTICATED_DENIAL) {
        return MLSError::InvalidState("ArchiveRestorePending".into());
    }
    if message.contains("WriterRollback:")
        || message.contains("space writer revision rolled back for ")
    {
        return MLSError::Cryptography(message);
    }
    match error {
        OrchestratorError::Mls(err) => err,
        OrchestratorError::InvalidInput(m) => MLSError::invalid_input(m),
        other => MLSError::Internal(other.to_string()),
    }
}

/// `web.transport_mek:{cid}` holds `secret || roster_hash || space` of the transport MEK this
/// device distributed into `space`; it is reusable only there.
fn stored_transport_mek(raw: &[u8], space: &str, transport_pub: [u8; 32]) -> Option<Mek> {
    let (secret, rest) = raw.split_first_chunk::<32>()?;
    let (roster_hash, stored_space) = rest.split_first_chunk::<32>()?;
    (stored_space == space.as_bytes()).then(|| {
        Mek::from_secret(
            (*secret).into(),
            *roster_hash,
            MekProvenance::Transport {
                transport_pub,
                created_here: true,
            },
        )
    })
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct WasmArchiveEvidence {
    pub(crate) message_id: String,
    pub(crate) conversation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) plaintext_json: Option<String>,
    pub(crate) labyrinth_frame_json: String,
    pub(crate) frame_nonce_b64: Option<String>,
    pub(crate) sequencer_receipt_json: Option<String>,
    pub(crate) original_sender_attestation_json: Option<String>,
    pub(crate) created_at_ms: i64,
}

type WasmRestoreCopy = (
    MessageRow,
    WasmArchiveEvidence,
    chat_wire::StoredArchivedReceipt,
);

fn wasm_restore_copies(
    conversation_id: &str,
    self_did: &str,
    messages: Vec<LoadedMessage>,
) -> Result<BTreeMap<String, Vec<WasmRestoreCopy>>, MLSError> {
    let mut by_id: BTreeMap<String, Vec<WasmRestoreCopy>> = BTreeMap::new();
    for message in messages {
        let archived = message.archived_receipt.as_ref().ok_or_else(|| {
            MLSError::Cryptography("archive frame missing sequencer receipt".into())
        })?;
        let nonce = message.frame_nonce.ok_or_else(|| {
            MLSError::Cryptography("archive frame missing blinded commitment nonce".into())
        })?;
        let receipt = &archived.signed.payload;
        let (sender_did, sender_device_id) = receipt
            .split_sender_device()
            .map_err(|_| MLSError::Cryptography("archive sender device malformed".into()))?;
        if message.thread_id != conversation_id
            || receipt.conversation_id != conversation_id
            || message.sender.as_deref() != Some(sender_did)
        {
            return Err(MLSError::Cryptography(
                "archive coordinates/attribution conflict".into(),
            ));
        }
        MLSMessagePayload::decode(&message.frame)
            .map_err(|e| MLSError::Cryptography(format!("invalid canonical archive frame: {e}")))?;
        let raw_frame_json =
            String::from_utf8(message.frame).map_err(|e| MLSError::Cryptography(e.to_string()))?;
        let plaintext_json =
            crate::security_policy::sanitize_inbound_media_embed_json(&raw_frame_json).into_owned();
        let row = MessageRow {
            message_id: message.message_id.clone(),
            conversation_id: conversation_id.into(),
            group_id: receipt.group_id.clone(),
            epoch: i64::try_from(receipt.epoch)
                .map_err(|_| MLSError::Cryptography("archive epoch overflow".into()))?,
            seq: i64::try_from(receipt.seq)
                .map_err(|_| MLSError::Cryptography("archive seq overflow".into()))?,
            sender_did: sender_did.into(),
            sender_device_id: sender_device_id.into(),
            plaintext_json,
            created_at_ms: i64::try_from(message.timestamp)
                .map_err(|_| MLSError::Cryptography("archive timestamp overflow".into()))?,
            is_own: sender_did == self_did,
        };
        let stored = chat_wire::StoredArchivedReceipt {
            sequencer_did: receipt.sequencer_did.clone(),
            conversation_id: receipt.conversation_id.clone(),
            group_id: receipt.group_id.clone(),
            epoch: receipt.epoch,
            sender_device_did_url: receipt.sender_device_did_url.clone(),
            entry_id: receipt.entry_id.clone(),
            archive_commitment: receipt.archive_commitment.to_vec(),
            seq: receipt.seq,
            issued_at_ms: receipt.issued_at_ms,
            key_id: archived.signed.key_id.clone(),
            signature: archived.signed.signature.to_vec(),
            generation: archived.generation,
            original_sender_attestation: Some(
                OriginalSenderArchiveAttestationEnvelope::from_labyrinth(
                    &archived.original_sender_attestation,
                ),
            ),
        };
        let evidence = WasmArchiveEvidence {
            message_id: row.message_id.clone(),
            conversation_id: conversation_id.into(),
            plaintext_json: Some(row.plaintext_json.clone()),
            labyrinth_frame_json: raw_frame_json,
            frame_nonce_b64: Some(STANDARD.encode(nonce)),
            sequencer_receipt_json: Some(
                serde_json::to_string(&stored).map_err(|e| MLSError::Internal(e.to_string()))?,
            ),
            original_sender_attestation_json: Some(
                serde_json::to_string(stored.original_sender_attestation.as_ref().ok_or_else(
                    || {
                        MLSError::Cryptography(
                            "archive copy missing original sender attestation".into(),
                        )
                    },
                )?)
                .map_err(|e| MLSError::Internal(e.to_string()))?,
            ),
            created_at_ms: row.created_at_ms,
        };
        let copies = by_id.entry(row.message_id.clone()).or_default();
        if copies.iter().all(|(kept, _, _)| *kept != row) {
            copies.push((row, evidence, stored));
        }
    }
    Ok(by_id)
}

fn select_wasm_restore_copy<'a>(
    copies: &'a [WasmRestoreCopy],
    local: Option<&MessageRow>,
    local_gap: bool,
) -> Option<&'a WasmRestoreCopy> {
    let Some(local) = local else {
        return match copies {
            [only] => Some(only),
            _ => None,
        };
    };
    let mut matching = copies.iter().filter(|(row, _, _)| {
        local.conversation_id == row.conversation_id
            && local.group_id == row.group_id
            && local.seq == row.seq
            && local.epoch == row.epoch
            && local.sender_did == row.sender_did
            && local.sender_device_id == row.sender_device_id
            && (local_gap
                || chat_wire::archive_frame_matches_local_plaintext(
                    &local.plaintext_json,
                    &row.plaintext_json,
                ))
    });
    let first = matching.next()?;
    (!local_gap || matching.next().is_none()).then_some(first)
}

fn hide_deleted_accounts_wasm(
    db: &WasmAccountDb<Rc<SqliteConn>>,
    conversation_id: &str,
    tombstoned_dids: &BTreeSet<String>,
    messages: &mut Vec<LoadedMessage>,
) -> Result<usize, MLSError> {
    use catbird_mls::client::deletion_authority::StoredAccountDeletion;

    let senders: BTreeSet<String> = messages.iter().filter_map(|m| m.sender.clone()).collect();
    let mut deleted: BTreeMap<String, StoredAccountDeletion> = BTreeMap::new();
    for did in &senders {
        if tombstoned_dids.contains(did) {
            deleted.insert(did.clone(), StoredAccountDeletion::SeqOnly(i64::MAX));
            continue;
        }
        if let Some(raw) = db
            .backend()
            .get_labyrinth_state(&chat_wire::account_deletion_key(conversation_id, did))?
        {
            let marker = AppliedAccountDeletion::decode(&raw)
                .unwrap_or(StoredAccountDeletion::SeqOnly(i64::MAX));
            deleted.insert(did.clone(), marker);
        }
    }
    for m in messages.iter() {
        if let (Some(sender), Some(r)) = (m.sender.as_deref(), m.archived_receipt.as_ref()) {
            if let Some(marker) = deleted.get(sender) {
                let seq = i64::try_from(r.signed.payload.seq).unwrap_or(i64::MAX);
                if let Ok((_, sender_device_id)) = r.signed.payload.split_sender_device() {
                    if marker.self_deleted_device_post_entry(seq, sender_device_id) {
                        return Err(MLSError::Cryptography(
                            "archive contains frame from self-deleted device at or after accountDeletedEntry"
                                .into(),
                        ));
                    }
                }
            }
        }
    }
    let before = messages.len();
    messages.retain(|m| match m.sender.as_deref().and_then(|s| deleted.get(s)) {
        Some(marker) => m.archived_receipt.as_ref().is_some_and(|r| {
            !marker.covers(
                i64::try_from(r.signed.payload.seq).unwrap_or(i64::MAX),
                Some(r.signed.payload.issued_at_ms),
            )
        }),
        None => true,
    });
    Ok(before - messages.len())
}

impl WasmMlsClient {
    /// A device can enroll before its first archive. Never turn a damaged
    /// snapshot into a legacy leaf with no floor.
    pub(crate) fn own_partridge_floor(
        &self,
    ) -> Result<Option<floors::PartridgeEpochFloorExt>, MLSError> {
        self.require_db_mls()?
            .backend()
            .get_account_meta(&floors::partridge_leaf_ext_snapshot_key(&self.account_did))?
            .map(|raw| {
                floors::decode_partridge_leaf_ext_snapshot(&raw)
                    .ok_or_else(|| MLSError::Cryptography("invalid Partridge leaf snapshot".into()))
            })
            .transpose()
    }

    fn cached_group_partridge_floors(
        &self,
        group_id: &[u8],
        epoch: i64,
    ) -> Result<CachedGroupPartridgeFloors, MLSError> {
        let cache_key = (group_id.to_vec(), epoch);
        if let Some(cached) = self.peer_floor_cache.borrow().get(&cache_key) {
            return Ok(cached.clone());
        }
        let db = self.require_db_mls()?;
        let provider = db.openmls_provider()?;
        self.peer_floor_group_loads
            .set(self.peer_floor_group_loads.get().saturating_add(1));
        let Some(group) = MlsGroup::load(provider.storage(), &GroupId::from_slice(group_id))
            .map_err(|e| MLSError::Internal(format!("load Partridge floor group: {e:?}")))?
        else {
            return Ok(CachedGroupPartridgeFloors::default());
        };
        let actual_epoch = group.epoch().as_u64() as i64;
        if !group.is_active() {
            let empty = CachedGroupPartridgeFloors::default();
            if actual_epoch == epoch {
                let mut cache = self.peer_floor_cache.borrow_mut();
                if cache.len() >= MAX_PEER_FLOOR_CACHE_ENTRIES {
                    cache.clear();
                }
                cache.insert(cache_key, empty.clone());
            }
            return Ok(empty);
        }
        let mut entries_by_root: HashMap<String, Vec<floors::PartridgeEpochFloorExt>> =
            HashMap::new();
        let mut errors_by_root: HashMap<String, String> = HashMap::new();
        for member in group.members() {
            let Ok(cred_str) = std::str::from_utf8(member.credential.serialized_content()) else {
                continue;
            };
            let root_did = cred_str.split('#').next().unwrap_or(cred_str);
            if errors_by_root.contains_key(root_did) {
                continue;
            }
            let Some(leaf) = group.public_group().leaf(member.index) else {
                continue;
            };
            match floors::extract_leaf_partridge_epoch_floor(leaf) {
                Ok(Some(ext)) => {
                    entries_by_root
                        .entry(root_did.to_owned())
                        .or_default()
                        .push(ext);
                }
                Ok(None) => {}
                Err(err) => {
                    errors_by_root.insert(root_did.to_owned(), err.to_string());
                }
            }
        }
        let mut by_root_did = HashMap::new();
        for (root_did, exts) in entries_by_root {
            if let Some(err) = errors_by_root.remove(&root_did) {
                by_root_did.insert(root_did, Err(err));
                continue;
            }
            match floors::merge_peer_partridge_epoch_floors(&root_did, exts) {
                Ok(Some(merged)) => {
                    by_root_did.insert(root_did, Ok(merged));
                }
                Ok(None) => {}
                Err(err) => {
                    by_root_did.insert(root_did, Err(err.to_string()));
                }
            }
        }
        for (root_did, err) in errors_by_root {
            by_root_did.insert(root_did, Err(err));
        }
        let floors_entry = CachedGroupPartridgeFloors { by_root_did };
        if actual_epoch == epoch {
            let mut cache = self.peer_floor_cache.borrow_mut();
            if cache.len() >= MAX_PEER_FLOOR_CACHE_ENTRIES {
                cache.clear();
            }
            cache.insert(cache_key, floors_entry.clone());
        }
        Ok(floors_entry)
    }

    /// Used by both enrolled sessions and the transport-only archive queue.
    /// Look up local state at wrapping time, even for cached directory answers.
    pub(crate) fn check_mailbox_floor(
        &self,
        did: &str,
        fetched: &EpochPublic,
        genesis: Option<[u8; 16]>,
    ) -> labyrinth::Result<()> {
        let lookup = || -> Result<_, MLSError> {
            let db = self.require_db_mls()?;
            let tx = db.backend();
            let anchor = tx
                .get_account_meta(&chat_wire::partridge_epoch_anchor_key(did))?
                .map(|raw| {
                    chat_wire::decode_partridge_epoch_anchor(&raw)
                        .map(|(seq, head)| floors::PartridgeLocalAnchor {
                            seq,
                            head,
                            genesis_id: None,
                        })
                        .ok_or_else(|| MLSError::Cryptography("invalid Partridge anchor".into()))
                })
                .transpose()?;
            if did == self.account_did {
                return Ok((None, None, anchor));
            }
            let witness = tx
                .get_account_meta(&floors::partridge_witness_epoch_floor_key(did))?
                .map(|raw| {
                    raw.parse::<u64>().map_err(|_| {
                        MLSError::Cryptography("invalid Partridge witness floor".into())
                    })
                })
                .transpose()?;
            let target_root = did.split('#').next().unwrap_or(did);
            let mut entries = Vec::new();
            for cid in tx.all_conversation_ids()? {
                if tx
                    .get_account_meta(&format!("retired_conversation:{cid}"))?
                    .is_some()
                    || tx
                        .get_account_meta(&format!("conversation_closed:{cid}"))?
                        .is_some()
                {
                    continue;
                }
                let Some(convo) = tx.get_conversation(&cid)? else {
                    continue;
                };
                let group_floors =
                    self.cached_group_partridge_floors(&convo.group_id, convo.epoch)?;
                if let Some(floor_res) = group_floors.by_root_did.get(target_root) {
                    match floor_res {
                        Ok(floor) => entries.push(*floor),
                        Err(err) => return Err(MLSError::InvalidState(err.clone())),
                    }
                }
            }
            Ok((
                floors::merge_peer_partridge_epoch_floors(did, entries)?,
                witness,
                anchor,
            ))
        };
        let (tree, witness, anchor) =
            lookup().map_err(|e| labyrinth::Error::Backend(format!("Partridge floor: {e}")))?;
        floors::enforce_partridge_mailbox_key_floor_with_genesis(
            did,
            fetched,
            genesis.as_ref(),
            tree.as_ref(),
            witness,
            anchor.as_ref(),
        )
        .map_err(|e| e.to_labyrinth_error())
    }

    pub(crate) fn wasm_archive_deps_with_gateway(
        &self,
    ) -> Result<(SessionDeps, Arc<WebArchiveGateway>), MLSError> {
        self.wasm_archive_deps_with_gateway_preverified(BTreeMap::new())
    }

    pub(crate) fn wasm_archive_deps_preverified(
        &self,
        preverified_deleted_dids: BTreeMap<String, u64>,
    ) -> Result<SessionDeps, MLSError> {
        self.wasm_archive_deps_with_gateway_preverified(preverified_deleted_dids)
            .map(|(deps, _)| deps)
    }

    pub(crate) fn wasm_archive_deps_with_gateway_preverified(
        &self,
        preverified_deleted_dids: BTreeMap<String, u64>,
    ) -> Result<(SessionDeps, Arc<WebArchiveGateway>), MLSError> {
        let db_conn = self.require_db_mls()?.backend().clone();
        let (session_token, device_id) = self.require_live_session()?;
        let scope_key = self.send_auth_scope_key(&session_token);
        let generation = self.archive_gateway_generation.get();
        let cached_gateway = self
            .archive_gateway
            .borrow()
            .as_ref()
            .filter(|cached| {
                cached.generation == generation
                    && cached.scope_key == scope_key
                    && cached.device_id == device_id
            })
            .map(|cached| Arc::clone(&cached.gateway));
        let gateway = match cached_gateway {
            Some(gateway) => gateway,
            None => {
                let (keys, _) = self.load_enrolled_signer_and_auth_gen()?;
                let public: [u8; 32] = keys.public().try_into().map_err(|_| {
                    MLSError::Cryptography("archive chat key is not Ed25519".into())
                })?;
                let signer = Arc::new(WebArchiveSigner { keys, public });
                let gateway = Arc::new(WebArchiveGateway {
                    client: self.http_view(),
                    db: WasmAccountDb::new(db_conn.clone()),
                    session_token: session_token.clone(),
                    device_id: device_id.clone(),
                    signer,
                    verified_inventories: RefCell::new(BTreeMap::new()),
                });
                *self.archive_gateway.borrow_mut() =
                    Some(crate::wasm_client::CachedArchiveGateway {
                        generation,
                        scope_key,
                        device_id: device_id.clone(),
                        gateway: Arc::clone(&gateway),
                    });
                gateway
            }
        };
        let signer = gateway.signer.clone();
        let transport = Arc::new(
            GatewayXrpcTransport::new(
                gateway.clone(),
                signer.clone(),
                self.account_did.clone(),
                device_id,
            )
            .with_home_ds_did(self.home_ds_did.clone())
            .with_clock(Arc::new(WasmArchiveClock)),
        );
        let deps = SessionDeps {
            did: self.account_did.clone(),
            transport,
            signer,
            vault: Arc::new(WasmArchiveVault {
                db: WasmAccountDb::new(db_conn.clone()),
                namespace: "wasm.session",
            }),
            placements: Arc::new(WasmArchiveVault {
                db: WasmAccountDb::new(db_conn.clone()),
                namespace: "wasm.placements",
            }),
            pds: Some(gateway.clone()),
            space: Some(Arc::new(SpaceXrpcTransport::new(gateway.clone()))),
            local_authority: Some(Arc::new(WasmLocalConversationAuthority {
                client: self.http_view(),
                db: WasmAccountDb::new(db_conn),
                session_token,
                tombstoned_pds_dids: std::sync::Mutex::new(BTreeSet::new()),
                preverified_deleted_dids,
            })),
            sequencer_receipt_key: None,
            default_conversation_authority_did: None,
            epoch_sync_mark: None,
        };
        Ok((deps, gateway))
    }

    async fn ensure_recovery_share_home_service_pin(&self) -> Result<(), MLSError> {
        let placements = WasmArchiveVault {
            db: WasmAccountDb::new(self.require_db_mls()?.backend().clone()),
            namespace: "wasm.placements",
        };
        // Once a verified RecoveryCustodianBinding is pinned, changing `#mls_ds` has ZERO
        // effect on existing v3 recovery shares or restore (`CB-48`).
        if catbird_mls::labyrinth::recovery_shares::load_pinned_custodian_binding(
            &placements,
            &self.account_did,
        )
        .map_err(|error| {
            MLSError::Cryptography(format!("Labyrinth recovery-share service pin: {error}"))
        })?
        .is_some()
        {
            return Ok(());
        }

        let (session_token, device_id) = self.require_live_session()?;
        let (keys, _) = self.load_enrolled_signer_and_auth_gen()?;
        let pub_bytes: [u8; 32] = keys
            .public()
            .try_into()
            .map_err(|_| MLSError::Cryptography("archive chat key is not Ed25519".into()))?;
        let signer_vk = ed25519_dalek::VerifyingKey::from_bytes(&pub_bytes)
            .map_err(|_| MLSError::Cryptography("invalid Ed25519 verifying key".into()))?;
        let archive_signer = WebArchiveSigner {
            keys,
            public: pub_bytes,
        };

        // Check whether the fresh cached DID document declares `#labyrinth_recovery`
        // before falling back to the proven home delivery-service declaration (`CB-48`).
        let mut recovery_custodian_did: Option<String> = None;
        if let Some(raw_doc) = self.fresh_cached_did_document(&self.account_did)? {
            if let Ok(doc_val) = serde_json::from_slice::<Value>(&raw_doc) {
                if let Some(services) = doc_val["service"].as_array() {
                    for svc in services {
                        let id = svc["id"].as_str().unwrap_or_default();
                        let stype = svc["type"].as_str().unwrap_or_default();
                        if id.ends_with("#labyrinth_recovery")
                            || stype == "LabyrinthRecoveryCustodian"
                        {
                            if let Some(ep) = svc["serviceEndpoint"].as_str() {
                                if let Ok(parsed_url) = url::Url::parse(ep) {
                                    if let Some(host) = parsed_url.host_str() {
                                        recovery_custodian_did = Some(match parsed_url.port() {
                                            Some(p) => format!("did:web:{host}%3A{p}"),
                                            None => format!("did:web:{host}"),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let custodian_did = match recovery_custodian_did {
            Some(did) => did,
            None => {
                // One-time custodian pin (`CB-48`) must verify the account's live PDS
                // declaration rather than a cached mismatch or pre-migration entry.
                let proven = self
                    .resolve_peer_home_ds_did_with_options(&session_token, &self.account_did, true)
                    .await?
                    .ok_or_else(|| {
                        MLSError::InvalidState(
                            "account home delivery-service declaration is unproven".into(),
                        )
                    })?;
                if proven != self.home_ds_did {
                    return Err(MLSError::InvalidState(
                        "account home delivery service differs from the configured service".into(),
                    ));
                }
                proven
            }
        };

        let epoch_number = self
            .require_db_mls()?
            .backend()
            .get_labyrinth_state("status_json")?
            .and_then(|raw| serde_json::from_slice::<LabyrinthBackupStatus>(&raw).ok())
            .map(|status| status.epoch_seq)
            .filter(|seq| *seq > 0)
            .unwrap_or(1);

        let mut binding = labyrinth::protocol::bindings::RecoveryCustodianBinding {
            account_did: self.account_did.clone(),
            custodian_did,
            share_generation: 1,
            prev_custodian_did: None,
            epoch_number,
            signer_device_id: device_id,
            signature: Vec::new(),
        };
        let sig_bytes = ChatKeySigner::sign(&archive_signer, &binding.canonical_signable_bytes())
            .map_err(MLSError::Cryptography)?;
        binding.signature = sig_bytes.to_vec();
        catbird_mls::labyrinth::recovery_shares::verify_and_pin_custodian_binding(
            &placements,
            &binding,
            &signer_vk,
            None,
        )
        .map_err(|error| {
            MLSError::Cryptography(format!("Labyrinth recovery-share service pin: {error}"))
        })?;
        Ok(())
    }

    pub(crate) fn wasm_archive_deps(&self) -> Result<SessionDeps, MLSError> {
        self.wasm_archive_deps_with_gateway().map(|(deps, _)| deps)
    }

    async fn acquire_reusable_mailbox_session(
        &self,
    ) -> Result<ReusableMailboxSession<'_>, MLSError> {
        let mut guard = self.mailbox_session.lock().await;
        let (session_token, device_id) = self.require_live_session()?;
        let scope_key = self.send_auth_scope_key(&session_token);
        let generation = self.archive_gateway_generation.get();
        let reuse = guard.as_ref().is_some_and(|cached| {
            cached.generation == generation
                && cached.scope_key == scope_key
                && cached.device_id == device_id
        });
        if !reuse {
            *guard = None;
            let session = self
                .wasm_archive_deps()?
                .enable()
                .await
                .map_err(wasm_archive_error)?;
            *guard = Some(crate::wasm_client::CachedMailboxSession {
                generation,
                scope_key,
                device_id,
                session,
            });
        }
        Ok(ReusableMailboxSession {
            guard,
            generation_cell: &self.archive_gateway_generation,
            generation,
        })
    }

    fn pin_wasm_conversation_coordinates(
        &self,
        conversation_id: &str,
        sequencer_did: &str,
        generation: u64,
        space_uri: Option<&str>,
        group_id: &[u8],
    ) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        if !sequencer_did.starts_with("did:") || sequencer_did.contains('#') {
            return Err(MLSError::Cryptography(
                "archive receipt has an invalid sequencer DID".into(),
            ));
        }
        let space_ref = match space_uri {
            Some(space) => {
                SpaceRef::parse(space).map_err(|e| MLSError::Cryptography(e.to_string()))?
            }
            None => {
                SpaceRef::conversation(sequencer_did, &format!("{conversation_id}-{generation}"))
            }
        };
        if space_ref.space_did != sequencer_did {
            return Err(MLSError::Cryptography(
                "conversation Space authority differs from pinned sequencer".into(),
            ));
        }
        let space = space_ref.to_string();
        let group_id = hex::encode(group_id);
        let key = format!(
            "wasm.placements:{}",
            thread_placement_key(&self.account_did)
        );
        let ts = now_ms();
        db.write_tx(|tx| {
            let mut placements: BTreeMap<String, ThreadPlacement> = tx
                .get_labyrinth_state(&key)?
                .map(|raw| serde_json::from_slice(&raw))
                .transpose()
                .map_err(|e| MLSError::Cryptography(format!("invalid archive Space pins: {e}")))?
                .unwrap_or_default();
            if let Some(existing) = placements.get(conversation_id) {
                existing
                    .validate()
                    .map_err(|e| MLSError::Cryptography(e.to_string()))?;
                let existing_space = existing
                    .space
                    .as_deref()
                    .ok_or_else(|| MLSError::Cryptography("archive Space pin is empty".into()))?;
                let existing_ref = SpaceRef::parse(existing_space)
                    .map_err(|e| MLSError::Cryptography(e.to_string()))?;
                if existing_ref.space_did != sequencer_did {
                    return Err(MLSError::Cryptography(
                        "archive receipt cannot replace the pinned sequencer".into(),
                    ));
                }
                if existing.generation > generation {
                    return Ok(());
                }
                if existing.generation == generation {
                    if existing_space != space {
                        return Err(MLSError::Cryptography(
                            "archive receipt conflicts with the pinned Space".into(),
                        ));
                    }
                    match existing.group_id.as_deref() {
                        Some(pinned) if pinned == group_id => return Ok(()),
                        Some(_) => {
                            return Err(MLSError::Cryptography(
                                "archive receipt conflicts with the pinned MLS group".into(),
                            ))
                        }
                        None => {}
                    }
                }
            }
            placements.insert(
                conversation_id.to_owned(),
                ThreadPlacement {
                    space: Some(space),
                    generation,
                    group_id: Some(group_id),
                    sequencer_did: Some(sequencer_did.to_owned()),
                },
            );
            tx.put_labyrinth_state(
                &key,
                &serde_json::to_vec(&placements).map_err(|e| MLSError::Internal(e.to_string()))?,
                ts,
            )
        })
    }

    pub(crate) fn pin_wasm_conversation(&self, conversation_id: &str) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        let Some(convo) = db.backend().get_conversation(conversation_id)? else {
            return Ok(());
        };
        let generation = u64::try_from(convo.generation).map_err(|_| {
            MLSError::Cryptography("archive conversation generation is negative".into())
        })?;
        self.pin_wasm_conversation_coordinates(
            conversation_id,
            &convo.sequencer_did,
            generation,
            convo.space_uri.as_deref(),
            &convo.group_id,
        )
    }

    fn pin_wasm_conversation_from_owner_history(
        &self,
        conversation_id: &str,
        history: &[LoadedMessage],
    ) -> Result<(), MLSError> {
        let newest = catbird_mls::labyrinth::owner_history_pin(conversation_id, history)?;
        self.pin_wasm_conversation_coordinates(
            conversation_id,
            &newest.signed.payload.sequencer_did,
            newest.generation,
            None,
            &newest.signed.payload.group_id,
        )
    }

    async fn save_wasm_archive_status(
        &self,
        session: &LabyrinthSession,
        recovery_code: bool,
        activate_if_anchored: bool,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        self.invalidate_archive_gateway();
        let ts = now_ms();
        let db = self.require_db_mls()?;
        let own_pub = session.latest_public().map_err(wasm_archive_error)?;
        // Resolve the genesis once, including when this device first restores
        // an archive at a non-zero epoch. Do not hold a SQLite write over HTTP.
        let genesis = if own_pub.is_genesis() {
            floors::derive_partridge_genesis_id(&own_pub.head)
        } else if let Some(prior) = self.own_partridge_floor()? {
            prior.genesis_id
        } else {
            session
                .resolve_own_genesis_id()
                .await
                .map_err(wasm_archive_error)?
        };
        let floor = session
            .own_partridge_epoch_floor_ext(genesis)
            .map_err(wasm_archive_error)?;
        // P0 S2b: when the restored/rotated Partridge session is on a chained epoch (>= 1),
        // automatically mint and persist a canonical `#recoveryChainProof` so outgoing
        // `requestLeafRecovery` (`add`) mutations carry it.
        if session.latest_epoch() >= 1 {
            if let Ok((epoch_number, epoch_head, promotion_sig)) =
                session.sign_latest_recovery_chain_proof().await
            {
                if epoch_number >= 1 {
                    let proof = catbird_mls::client::chat_wire::build_recovery_chain_proof(
                        epoch_number,
                        &epoch_head,
                        &promotion_sig,
                        None,
                    );
                    if let Ok(proof_json) = serde_json::to_string(&proof) {
                        let _ = db.write_tx(|tx| {
                            tx.put_account_meta(
                                catbird_mls::client::chat_wire::OWN_ADMISSION_PROOF_META_KEY,
                                &proof_json,
                                ts,
                            )
                        });
                    }
                }
            }
        }
        let (status, retry_activation_refresh) = db.write_tx(|tx| {
            let mut status = match tx.get_labyrinth_state("status_json")? {
                Some(raw) => serde_json::from_slice::<LabyrinthBackupStatus>(&raw)
                    .map_err(|e| MLSError::Internal(e.to_string()))?,
                None => LabyrinthBackupStatus {
                    backup_enabled: true,
                    archive_established: false,
                    mailbox_space_uri: catbird_mls::client::personal_mailbox_space_uri(
                        &self.account_did,
                    ),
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
            let had_pending_publication = status.pending_directory_epoch.is_some();
            // A session exists only after it opened or created the archive on the server.
            status.archive_established = true;
            status.epoch_seq = session.latest_epoch();
            status.recovery_method_stale |= session.recovery_method_stale();
            status.has_recovery_code |= recovery_code;
            if !status.active_device_ids.contains(&self.device_id) {
                status.active_device_ids.push(self.device_id.clone());
            }
            status.pending_directory_epoch = session.pending_directory_epoch();
            if session.directory_publish_attempted() {
                status.directory_publication_retry_count =
                    status.directory_publication_retry_count.saturating_add(1);
            }
            status.directory_publication_error =
                session.directory_publish_error().map(str::to_owned);
            status.directory_publication_stalled = status.pending_directory_epoch.is_some()
                && status.directory_publication_error.is_some();
            if recovery_code {
                status
                    .rotation_exclusions
                    .retain(|exclusion| exclusion.recovery_method.as_deref() != Some("code"));
            }
            if status.pending_directory_epoch.is_none()
                && (had_pending_publication || activate_if_anchored)
            {
                tx.put_account_meta(PENDING_ARCHIVE_ACTIVATION_REFRESH, "1", ts)?;
            }
            let retry_activation_refresh = status.pending_directory_epoch.is_none()
                && tx
                    .get_account_meta(PENDING_ARCHIVE_ACTIVATION_REFRESH)?
                    .is_some();
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
                ts,
            )?;
            let anchor_key = chat_wire::partridge_epoch_anchor_key(&self.account_did);
            if let Some(raw) = tx.get_account_meta(&anchor_key)? {
                let (seq, head) = chat_wire::decode_partridge_epoch_anchor(&raw)
                    .ok_or_else(|| MLSError::Cryptography("invalid own Partridge anchor".into()))?;
                if own_pub.seq < seq || (own_pub.seq == seq && own_pub.head != head) {
                    return Err(MLSError::Cryptography(
                        "own Partridge anchor rollback".into(),
                    ));
                }
            }
            if let Some(previous) = self.own_partridge_floor()? {
                if previous.genesis_id != floor.genesis_id
                    || previous.epoch_floor > floor.epoch_floor
                    || (previous.epoch_floor == floor.epoch_floor && previous != floor)
                {
                    return Err(MLSError::Cryptography(
                        "conflicting Partridge leaf snapshot".into(),
                    ));
                }
            }
            tx.put_account_meta(
                &anchor_key,
                &chat_wire::encode_partridge_epoch_anchor(own_pub.seq, &own_pub.head),
                ts,
            )?;
            tx.put_account_meta(
                &floors::partridge_leaf_ext_snapshot_key(&self.account_did),
                &floors::encode_partridge_leaf_ext_snapshot(&floor)?,
                ts,
            )?;
            tx.put_account_meta(
                &floors::partridge_genesis_id_key(&self.account_did),
                &floors::encode_partridge_genesis_id(&genesis),
                ts,
            )?;
            Ok((status, retry_activation_refresh))
        })?;
        self.finish_pending_approval_after_archive_promotion(retry_activation_refresh)
            .await;
        Ok(status)
    }
    fn set_recovery_needs_attention(
        &self,
        needs_attention: bool,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        self.require_db_mls()?.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("Labyrinth status not initialized".into()))?;
            let mut status: LabyrinthBackupStatus =
                serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            status.recovery_needs_attention = needs_attention;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
                now_ms(),
            )?;
            Ok(status)
        })
    }

    pub(crate) fn acknowledge_recovery_attention_impl(
        &self,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        self.set_recovery_needs_attention(false)
    }

    /// Refresh a pending chat enrollment only after Labyrinth proved its head anchored. A durable
    /// intent survives a transient mls-ds refresh failure; the next ordinary archive status save
    /// retries once. Only `enroll_device_live` may clear local pending state after reading the
    /// authoritative mls-ds device as active; that path also publishes its deferred keys.
    async fn finish_pending_approval_after_archive_promotion(&self, promoted: bool) {
        if !promoted {
            return;
        }
        let Ok(db) = self.require_db_mls() else {
            return;
        };
        if let Err(error) =
            db.write_tx(|tx| tx.put_account_meta(PENDING_ARCHIVE_ACTIVATION_REFRESH, "1", now_ms()))
        {
            tracing::warn!(%error, "could not persist pending archive activation refresh");
            return;
        }
        match self.is_device_pending_approval_impl() {
            Ok(false) => {
                let _ =
                    db.write_tx(|tx| tx.delete_account_meta(PENDING_ARCHIVE_ACTIVATION_REFRESH));
                return;
            }
            Ok(true) => {}
            Err(error) => {
                tracing::warn!(%error, "could not inspect pending archive device activation");
                return;
            }
        }
        let (Some((session_token, canonical_dev_id)), Ok((signer, _))) = (
            self.live_session(),
            self.load_enrolled_signer_and_auth_gen(),
        ) else {
            return;
        };
        match self
            .enroll_device_live(&session_token, &canonical_dev_id, &signer)
            .await
        {
            Ok(()) => {
                let _ =
                    db.write_tx(|tx| tx.delete_account_meta(PENDING_ARCHIVE_ACTIVATION_REFRESH));
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    "directory publication completed but device activation refresh failed"
                );
            }
        }
    }

    /// Retry only a durably pending archive publication or device activation during ordinary
    /// sync. The local checks keep the common path network-free; a missing archive is never
    /// replaced with a newly enabled, single-source session.
    pub(crate) async fn retry_pending_wasm_archive_on_sync(&self) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        let pending = match db.backend().get_labyrinth_state("status_json")? {
            Some(raw) => serde_json::from_slice::<LabyrinthBackupStatus>(&raw)
                .map_err(|error| MLSError::Internal(error.to_string()))?
                .pending_directory_epoch
                .is_some(),
            None => false,
        } || db
            .backend()
            .get_account_meta(PENDING_ARCHIVE_ACTIVATION_REFRESH)?
            .is_some();
        if !pending {
            return Ok(());
        }

        let session = self
            .wasm_archive_deps()?
            .open()
            .await
            .map_err(wasm_archive_error)?
            .ok_or_else(|| {
                MLSError::InvalidState(
                    "pending archive lifecycle has no verified archive session".into(),
                )
            })?;
        self.save_wasm_archive_status(&session, false, false)
            .await?;
        Ok(())
    }

    pub(crate) async fn enable_labyrinth_live_impl(
        &self,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        let session = self
            .wasm_archive_deps()?
            .enable()
            .await
            .map_err(wasm_archive_error)?;
        self.save_wasm_archive_status(&session, false, false).await
    }

    pub(crate) async fn create_recovery_code_live_impl(&self) -> Result<String, MLSError> {
        let _recovery = self.recovery_changes.lock().await;
        self.ensure_recovery_share_home_service_pin().await?;
        let mut session = self
            .wasm_archive_deps()?
            .enable()
            .await
            .map_err(wasm_archive_error)?;
        self.set_recovery_needs_attention(true)?;
        // Finishing the removal after this would replace the code returned here.
        if !self.unfinished_device_removals()?.is_empty() {
            self.finish_pending_removals(&mut session).await?;
        }
        let code = session
            .create_recovery_code()
            .await
            .map_err(wasm_archive_error)?;
        if let Err(error) = self.save_wasm_archive_status(&session, true, false).await {
            tracing::warn!(%error, "recovery code created but archive status refresh failed");
        }
        Ok(code)
    }

    pub(crate) async fn restore_with_recovery_code_live_impl(
        &self,
        code: &str,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        let deps = self.wasm_archive_deps()?;
        if deps
            .recovery_code_requires_share(code)
            .await
            .map_err(wasm_archive_error)?
        {
            self.ensure_recovery_share_home_service_pin().await?;
        }
        let session = deps
            .restore_with_recovery_code(code)
            .await
            .map_err(wasm_archive_error)?;
        let status = self.save_wasm_archive_status(&session, true, true).await?;
        self.restore_archived_conversations_after_recovery("recovery-code")
            .await;
        Ok(status)
    }

    pub(crate) async fn register_passkey_prf_live_impl(
        &self,
        credential_id: &[u8],
        prf_output_32: &[u8],
        rp_id: Option<&str>,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        if credential_id.is_empty() || prf_output_32.len() != 32 {
            return Err(MLSError::invalid_input(
                "passkey PRF requires non-empty credential_id and 32-byte PRF output",
            ));
        }
        let prf_zeroizing = Zeroizing::new(prf_output_32.to_vec());
        let _recovery = self.recovery_changes.lock().await;
        self.ensure_recovery_share_home_service_pin().await?;
        let mut session = self
            .wasm_archive_deps()?
            .enable()
            .await
            .map_err(wasm_archive_error)?;
        // Finishing the removal after this would replace the passkey registered here.
        self.finish_pending_removals(&mut session).await?;
        session
            .create_passkey_recovery_with_rp_id(&prf_zeroizing, credential_id, rp_id)
            .await
            .map_err(wasm_archive_error)?;
        let status = self
            .save_wasm_archive_status(&session, false, false)
            .await?;
        self.persist_passkey_status(&status, credential_id, rp_id)
    }

    fn persist_passkey_status(
        &self,
        status: &LabyrinthBackupStatus,
        credential_id: &[u8],
        rp_id: Option<&str>,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            let mut st = status.clone();
            st.has_passkey_prf = true;
            st.rotation_exclusions
                .retain(|e| e.recovery_method.as_deref() != Some("passkey"));
            tx.put_labyrinth_state("passkey_credential_id", credential_id, ts)?;
            if let Some(rp) = rp_id {
                tx.put_labyrinth_state("passkey_rp_id", rp.as_bytes(), ts)?;
            }
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&st).map_err(|e| MLSError::Internal(e.to_string()))?,
                ts,
            )?;
            Ok(st)
        })
    }

    pub(crate) async fn labyrinth_recovery_presence_impl(
        &self,
    ) -> Result<WasmLabyrinthRecoveryPresence, MLSError> {
        let (deps, gateway) = self.wasm_archive_deps_with_gateway()?;
        let presence = deps.recovery_presence().await.map_err(wasm_archive_error)?;
        let archive_exists = presence.mailbox_epoch || presence.pds_head || presence.ds_head;
        let mut methods = Vec::new();
        if archive_exists {
            let space_uri = catbird_mls::client::personal_mailbox_space_uri(&self.account_did);
            let space_rpc = SpaceXrpcTransport::new(gateway);
            let mut cursor: Option<String> = None;
            for _ in 0..10 {
                let mut params = vec![
                    ("space", space_uri.clone()),
                    ("repo", self.account_did.clone()),
                    ("collection", nsid::VIRTUAL_DEVICE.to_owned()),
                    ("limit", "100".to_owned()),
                ];
                if let Some(ref next) = cursor {
                    params.push(("cursor", next.clone()));
                }
                match space_rpc
                    .query("com.atproto.space.listRecords", &params)
                    .await
                {
                    Ok(body) => {
                        let (page_methods, next_cursor) =
                            extract_recovery_methods_from_list_records(&body);
                        methods.extend(page_methods);
                        cursor = next_cursor;
                        if cursor.is_none() {
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            account_did = %self.account_did,
                            ?err,
                            "remote recovery method discovery failed; keeping archive presence signal"
                        );
                        break;
                    }
                }
            }
        }
        Ok(WasmLabyrinthRecoveryPresence::from_signals(
            presence.local_state,
            presence.mailbox_epoch,
            presence.pds_head,
            presence.ds_head,
            methods,
        ))
    }

    pub(crate) async fn list_passkey_bundles_for_rp_id_impl(
        &self,
        rp_id: &str,
    ) -> Result<Vec<catbird_mls::client::PasskeyBundleView>, MLSError> {
        let bundles = self
            .wasm_archive_deps()?
            .list_passkey_bundles_for_rp_id(rp_id)
            .await
            .map_err(wasm_archive_error)?;
        Ok(bundles
            .into_iter()
            .map(|b| catbird_mls::client::PasskeyBundleView {
                vdevice_id: b.vdevice_id.to_vec(),
                credential_id: b.credential_id,
                rp_id: b.rp_id,
                created_at: b.created_at,
                last_used_at: b.last_used_at,
            })
            .collect())
    }

    pub(crate) async fn restore_with_passkey_prf_impl(
        &self,
        credential_id: &[u8],
        prf_output_32: &[u8],
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        if credential_id.is_empty() || prf_output_32.len() != 32 {
            return Err(MLSError::invalid_input(
                "passkey PRF restore requires non-empty credential_id and 32-byte PRF output",
            ));
        }
        let _ = self.require_live_session()?;
        let prf_zeroizing = Zeroizing::new(prf_output_32.to_vec());
        let deps = self.wasm_archive_deps()?;
        if deps
            .passkey_recovery_requires_share(credential_id, &prf_zeroizing)
            .await
            .map_err(wasm_archive_error)?
        {
            self.ensure_recovery_share_home_service_pin().await?;
        }
        let session = deps
            .restore_with_passkey_prf(credential_id, &prf_zeroizing)
            .await
            .map_err(wasm_archive_error)?;
        let status = self.save_wasm_archive_status(&session, false, true).await?;
        let updated = self.persist_passkey_status(&status, credential_id, None)?;
        self.restore_archived_conversations_after_recovery("passkey-prf")
            .await;
        Ok(updated)
    }

    /// Reconcile and durably expose the enrolled device's archive state before offering an OTC
    /// code. `SessionDeps::open` adopts a strictly verified newer dual-source head before it may
    /// retry any held local publication. A suppressed publication failure remains visible on the
    /// returned session, so an offer is forbidden until both the error and pending epoch clear.
    /// A client without an enrolled signer is the existing stateless new-device path.
    pub(crate) async fn ensure_wasm_archive_ready_for_otc_offer(&self) -> Result<(), MLSError> {
        if self
            .require_db_mls()?
            .backend()
            .get_labyrinth_state("device_signer_json")?
            .is_none()
        {
            return Ok(());
        }
        let deps = self.wasm_archive_deps()?;
        let session = match deps.clone().open().await.map_err(wasm_archive_error)? {
            Some(session) => session,
            None => deps.enable().await.map_err(wasm_archive_error)?,
        };
        let status = self
            .save_wasm_archive_status(&session, false, false)
            .await?;
        if let Some(error) = status.directory_publication_error.as_deref() {
            return Err(MLSError::InvalidState(format!(
                "archive directory is not ready for an OTC offer: {error}"
            )));
        }
        if let Some(epoch) = status.pending_directory_epoch {
            return Err(MLSError::InvalidState(format!(
                "archive epoch {epoch} is still pending directory publication"
            )));
        }
        Ok(())
    }

    pub(crate) async fn start_otc_pairing_impl(
        &self,
        six_digit_code: &str,
    ) -> Result<OtcInitiatedSession, MLSError> {
        let parsed = labyrinth::otc::OneTimeCode::parse(six_digit_code)
            .map_err(|_| MLSError::invalid_input("invalid 6-digit OTC code"))?;
        let code_digest = Zeroizing::new(Sha256::digest(parsed.as_str().as_bytes()).into());
        let now_u64 = now_ms().max(0) as u64;
        let (initiator, session_id_hex, expires_at_ms, ek_len) = self
            .wasm_archive_deps()?
            .start_otc_session(parsed.as_str(), now_u64)
            .await
            .map_err(wasm_archive_error)?;
        *self.pending_otc_initiator.borrow_mut() = Some(crate::wasm_client::PendingOtcInitiator {
            session_id_hex: session_id_hex.clone(),
            initiator,
            initiator_mlkem768_ek_len: ek_len,
            code_digest,
            finished_reply_digest: None,
        });
        Ok(OtcInitiatedSession {
            session_id_hex,
            expires_at_ms: i64::try_from(expires_at_ms).unwrap_or(i64::MAX),
            initiator_mlkem768_ek_len: ek_len,
        })
    }

    pub(crate) async fn start_otc_pairing_with_generated_code_impl(
        &self,
    ) -> Result<OtcInitiatedPairing, MLSError> {
        let code = labyrinth::otc::OneTimeCode::generate()
            .map_err(|e| MLSError::Cryptography(format!("generate OneTimeCode: {e}")))?;
        let six_digit_code = code.as_str().to_owned();
        let formatted_code = code.format_grouped();
        let initiated = self.start_otc_pairing_impl(&six_digit_code).await?;
        Ok(OtcInitiatedPairing {
            session_id_hex: initiated.session_id_hex,
            six_digit_code,
            formatted_code,
            expires_at_ms: initiated.expires_at_ms,
            initiator_mlkem768_ek_len: initiated.initiator_mlkem768_ek_len,
        })
    }

    pub(crate) async fn list_pending_otc_sessions_impl(
        &self,
    ) -> Result<Vec<PendingOtcSessionInfo>, MLSError> {
        let now_u64 = now_ms().max(0) as u64;
        let deps = self.wasm_archive_deps()?;
        let own_pubkey = deps.signer.public_key();
        let sessions = deps
            .list_pending_otc_sessions(now_u64)
            .await
            .map_err(wasm_archive_error)?;
        let mut out = Vec::new();
        for session in sessions {
            if session.initiator_device_key_pubkey.0.as_slice() == own_pubkey.as_slice() {
                continue;
            }
            let created_at_ms = labyrinth::records::ms_from_datetime(&session.created_at)
                .map_err(|_| MLSError::Internal("Malformed OTC createdAt".into()))?;
            let expires_at_ms = labyrinth::records::ms_from_datetime(&session.expires_at)
                .map_err(|_| MLSError::Internal("Malformed OTC expiresAt".into()))?;
            out.push(PendingOtcSessionInfo {
                session_id_hex: session.session_id,
                initiator_device_key_pubkey: session.initiator_device_key_pubkey.0,
                created_at_ms: i64::try_from(created_at_ms).unwrap_or(i64::MAX),
                expires_at_ms: i64::try_from(expires_at_ms).unwrap_or(i64::MAX),
            });
        }
        Ok(out)
    }

    pub(crate) fn cancel_otc_pairing_impl(&self) -> Result<(), MLSError> {
        *self.pending_otc_initiator.borrow_mut() = None;
        *self.pending_otc_offer_digits.borrow_mut() = None;
        if let Ok(db) = self.require_db_mls() {
            let _ = db.write_tx(|tx| {
                let _ = tx.delete_labyrinth_state_key("pending_otc_offer");
                let _ = tx.delete_labyrinth_state_key("pending_otc_digits");
                Ok(())
            });
        }
        Ok(())
    }

    pub(crate) async fn poll_otc_pairing_impl(
        &self,
        six_digit_code: &str,
    ) -> Result<OtcPairingPollOutcome, MLSError> {
        let parsed = labyrinth::otc::OneTimeCode::parse(six_digit_code)
            .map_err(|_| MLSError::invalid_input("invalid 6-digit OTC code"))?;
        let provided_digest: [u8; 32] = Sha256::digest(parsed.as_str().as_bytes()).into();
        let (session_id_hex, ek_len) = {
            let guard = self.pending_otc_initiator.borrow();
            let Some(pending) = guard.as_ref() else {
                return Err(MLSError::InvalidState(
                    "No pending live OTC initiator session".into(),
                ));
            };
            if !bool::from(pending.code_digest.ct_eq(&provided_digest)) {
                return Err(MLSError::insufficient_permissions(
                    "OTC code does not match initiated session",
                ));
            }
            (
                pending.session_id_hex.clone(),
                pending.initiator_mlkem768_ek_len,
            )
        };
        let session_id = hex::decode(&session_id_hex)
            .map_err(|_| MLSError::Internal("invalid OTC session_id_hex".into()))?;
        let now_u64 = now_ms().max(0) as u64;
        let reply = self
            .wasm_archive_deps()?
            .fetch_otc_responder_reply(&session_id_hex, now_u64)
            .await
            .map_err(wasm_archive_error)?;
        let (responder_msg, sealed_payload, kem_ct_len) = match reply {
            catbird_mls::labyrinth::OtcReplyPoll::Pending => {
                return Ok(OtcPairingPollOutcome::WaitingForApproval);
            }
            catbird_mls::labyrinth::OtcReplyPoll::Expired => {
                let mut guard = self.pending_otc_initiator.borrow_mut();
                if guard
                    .as_ref()
                    .is_some_and(|p| p.session_id_hex == session_id_hex)
                {
                    *guard = None;
                }
                return Ok(OtcPairingPollOutcome::Expired);
            }
            catbird_mls::labyrinth::OtcReplyPoll::Ready {
                responder_msg,
                sealed_payload,
                kem_ct_len,
            } => (responder_msg, sealed_payload, kem_ct_len),
        };
        let reply_digest = {
            let mut hasher = Sha256::new();
            hasher.update(b"catbird-mls-otc-reply-v1\0");
            hasher.update(responder_msg.yb);
            for part in [
                responder_msg.kem_ct.as_slice(),
                responder_msg.ad.as_slice(),
                sealed_payload.as_slice(),
            ] {
                hasher.update((part.len() as u64).to_be_bytes());
                hasher.update(part);
            }
            let d: [u8; 32] = hasher.finalize().into();
            d
        };
        let initiator = {
            let mut guard = self.pending_otc_initiator.borrow_mut();
            let Some(pending) = guard.as_mut().filter(|p| {
                p.session_id_hex == session_id_hex
                    && bool::from(p.code_digest.ct_eq(&provided_digest))
            }) else {
                return Err(MLSError::InvalidState(
                    "No pending live OTC initiator session".into(),
                ));
            };
            match pending.finished_reply_digest.as_ref() {
                Some(tried) if !bool::from(tried.ct_eq(&reply_digest)) => {
                    *guard = None;
                    return Err(MLSError::InvalidState(
                        "OTC responder reply changed after it was first read; start pairing again"
                            .into(),
                    ));
                }
                _ => pending.finished_reply_digest = Some(Zeroizing::new(reply_digest)),
            }
            pending.initiator.clone()
        };
        let completed = self
            .wasm_archive_deps()?
            .complete_otc_session_with_reply(
                initiator,
                &session_id_hex,
                responder_msg,
                sealed_payload,
                kem_ct_len,
            )
            .await;
        let (session, new_epoch, kem_ct_len) = match completed {
            Ok(out) => {
                let mut guard = self.pending_otc_initiator.borrow_mut();
                if guard
                    .as_ref()
                    .is_some_and(|p| p.session_id_hex == session_id_hex)
                {
                    *guard = None;
                }
                out
            }
            Err(failure) => {
                if !failure.may_retry_same_reply {
                    let mut guard = self.pending_otc_initiator.borrow_mut();
                    if guard
                        .as_ref()
                        .is_some_and(|p| p.session_id_hex == session_id_hex)
                    {
                        *guard = None;
                    }
                }
                return Err(wasm_archive_error(failure.error));
            }
        };
        let new_epoch_seq = self
            .persist_otc_pairing_epoch(&session, new_epoch, &session_id_hex)
            .await?;
        self.restore_archived_conversations_after_recovery("otc-poll")
            .await;
        Ok(OtcPairingPollOutcome::Completed {
            completion: OtcPairingCompletion {
                session_id,
                initiator_mlkem768_ek_len: ek_len,
                responder_mlkem768_ct_len: kem_ct_len,
                new_epoch_seq,
            },
        })
    }

    async fn persist_otc_pairing_epoch(
        &self,
        session: &LabyrinthSession,
        new_epoch: u64,
        session_id_hex: &str,
    ) -> Result<u64, MLSError> {
        let status = self.save_wasm_archive_status(session, false, true).await?;
        let new_epoch_seq = status.epoch_seq.max(new_epoch);
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            let mut st = status.clone();
            st.epoch_seq = new_epoch_seq;
            if !st.active_device_ids.contains(&self.device_id) {
                st.active_device_ids.push(self.device_id.clone());
            }
            tx.upsert_mutation_journal(&MutationJournalRow {
                journal_id: format!("otc-epoch-{new_epoch_seq}"),
                op_type: "epoch_rotation".to_string(),
                epoch_seq: new_epoch_seq,
                state_json: json!({
                    "trigger": "otc_pq_pairing",
                    "sessionId": session_id_hex,
                })
                .to_string(),
                status: "completed".to_string(),
                created_at_ms: ts,
                updated_at_ms: ts,
            })?;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&st).map_err(|e| MLSError::Internal(e.to_string()))?,
                ts,
            )
        })?;
        Ok(new_epoch_seq)
    }

    pub(crate) async fn propose_peer_repin_impl(
        &self,
        peer_did: &str,
    ) -> Result<PeerRepinProposalInfo, MLSError> {
        const PEER_REPIN_HOLD_MS: i64 = 72 * 60 * 60 * 1000;
        let peer_did = normalize_account_did(peer_did)?;
        let mut session = self
            .wasm_archive_deps()?
            .enable()
            .await
            .map_err(wasm_archive_error)?;
        let proposal = session
            .propose_repin(&peer_did)
            .await
            .map_err(wasm_archive_error)?;
        let offered_head_hex = hex::encode(proposal.offered_head);
        let hold_key = format!("wasm.repin_hold:{peer_did}:{offered_head_hex}");
        let ts = now_ms();
        let first_seen_ms = self.require_db_mls()?.write_tx(|tx| {
            if let Some(raw) = tx.get_labyrinth_state(&hold_key)? {
                if let Some(saved) = std::str::from_utf8(&raw)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                {
                    return Ok(saved);
                }
            }
            tx.put_labyrinth_state(&hold_key, ts.to_string().as_bytes(), ts)?;
            Ok(ts)
        })?;
        let eligible_at_ms = first_seen_ms.saturating_add(PEER_REPIN_HOLD_MS);
        let hold_remaining_ms = (eligible_at_ms - ts).max(0);
        Ok(PeerRepinProposalInfo {
            did: proposal.did,
            previous_seq: proposal.pinned_seq,
            old_safety_number: proposal.old_safety_number,
            offered_seq: proposal.offered_seq,
            offered_head_hex,
            safety_number: proposal.new_safety_number,
            eligible_at_ms,
            hold_remaining_ms,
        })
    }

    pub(crate) async fn repin_peer_impl(
        &self,
        peer_did: &str,
        confirmed_head: &[u8],
    ) -> Result<(), MLSError> {
        const PEER_REPIN_HOLD_MS: i64 = 72 * 60 * 60 * 1000;
        let peer_did = normalize_account_did(peer_did)?;
        let head: [u8; 32] = confirmed_head
            .try_into()
            .map_err(|_| MLSError::invalid_input("confirmed_head must be 32 bytes"))?;
        let head_hex = hex::encode(head);
        let hold_key = format!("wasm.repin_hold:{peer_did}:{head_hex}");
        let ts = now_ms();
        let db = self.require_db_mls()?;
        let first_seen_ms = db
            .backend()
            .get_labyrinth_state(&hold_key)?
            .and_then(|raw| String::from_utf8(raw).ok()?.parse::<i64>().ok())
            .ok_or_else(|| {
                MLSError::InvalidState(
                    "PeerRepinProposalRequired: call proposePeerRepin before repinPeer".into(),
                )
            })?;
        let eligible_at_ms = first_seen_ms.saturating_add(PEER_REPIN_HOLD_MS);
        if ts < eligible_at_ms {
            return Err(MLSError::InvalidState(format!(
                "PeerRepinHoldActive: {}ms remaining before peer chain reset can be accepted",
                eligible_at_ms - ts
            )));
        }
        let mut session = self
            .wasm_archive_deps()?
            .enable()
            .await
            .map_err(wasm_archive_error)?;
        session
            .repin_peer(&peer_did, head)
            .await
            .map_err(wasm_archive_error)?;
        let updated_peer_anchor = session.peer_pin_anchor(&peer_did);
        self.save_wasm_archive_status(&session, false, false)
            .await?;
        db.write_tx(|tx| {
            let _ = tx.delete_labyrinth_state_key(&hold_key);
            if let Some((seq, pinned_head)) = updated_peer_anchor {
                let anchor_key =
                    catbird_mls::client::chat_wire::partridge_epoch_anchor_key(&peer_did);
                tx.put_account_meta(
                    &anchor_key,
                    &catbird_mls::client::chat_wire::encode_partridge_epoch_anchor(
                        seq,
                        &pinned_head,
                    ),
                    ts,
                )?;
            }
            Ok(())
        })
    }

    fn reserve_recovery_generation_tx(
        tx: &crate::sqlite_conn::SqliteConn,
        current: u64,
        ts: i64,
    ) -> Result<u64, MLSError> {
        let high_water = tx
            .get_labyrinth_state(RECOVERY_GENERATION_HIGH_WATER)?
            .map(|value| {
                serde_json::from_slice::<u64>(&value).map_err(|e| MLSError::Internal(e.to_string()))
            })
            .transpose()?
            .unwrap_or_default();
        let generation = match high_water.max(current) {
            0 => new_recovery_generation(),
            old if old < MAX_JS_SAFE_INTEGER => old + 1,
            _ => new_recovery_generation(),
        };
        tx.put_labyrinth_state(
            RECOVERY_GENERATION_HIGH_WATER,
            &serde_json::to_vec(&generation).map_err(|e| MLSError::Internal(e.to_string()))?,
            ts,
        )?;
        Ok(generation)
    }

    /// Earlier builds stored recovery generations that JavaScript cannot represent, so every call
    /// returning the backup status failed. Replace such a value when the database is opened. No
    /// receipt can refer to it, because it never reached the caller.
    pub(crate) fn repair_recovery_generation_tx(
        tx: &crate::sqlite_conn::SqliteConn,
        ts: i64,
    ) -> Result<(), MLSError> {
        let Some(raw) = tx.get_labyrinth_state("status_json")? else {
            return Ok(());
        };
        // Reading a status that does not parse is for its own callers to report.
        let Ok(mut status) = serde_json::from_slice::<LabyrinthBackupStatus>(&raw) else {
            return Ok(());
        };
        if status.recovery_generation <= MAX_JS_SAFE_INTEGER {
            return Ok(());
        }
        status.recovery_generation =
            Self::reserve_recovery_generation_tx(tx, status.recovery_generation, ts)?;
        tx.put_labyrinth_state(
            "status_json",
            &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
            ts,
        )
    }

    fn begin_recovery_generation(&self) -> Result<(bool, u64), MLSError> {
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("Labyrinth status not initialized".into()))?;
            let mut status: LabyrinthBackupStatus =
                serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            let previous_attention = status.recovery_needs_attention;
            status.recovery_generation =
                Self::reserve_recovery_generation_tx(tx, status.recovery_generation, ts)?;
            status.recovery_needs_attention = true;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
                ts,
            )?;
            Ok((previous_attention, status.recovery_generation))
        })
    }

    pub(crate) fn acknowledge_recovery_generation_impl(
        &self,
        expected_generation: u64,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        if expected_generation == 0 {
            return Err(MLSError::invalid_input(
                "recovery receipt generation must be nonzero",
            ));
        }
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("Labyrinth status not initialized".into()))?;
            let mut status: LabyrinthBackupStatus =
                serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            if status.recovery_generation != expected_generation {
                return Err(MLSError::InvalidState("StaleRecoveryReceipt".into()));
            }
            status.recovery_needs_attention = false;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
                ts,
            )?;
            Ok(status)
        })
    }

    pub(crate) async fn respond_otc_pairing_impl(
        &self,
        session_id_hex: &str,
        six_digit_code: Option<&str>,
    ) -> Result<(), MLSError> {
        let ts = now_ms();
        let mem_digits = self.pending_otc_offer_digits.borrow().clone();
        let db = self.require_db_mls()?;
        let resolved_digits = db.write_tx(|tx| {
            if let Some(raw_offer) = tx.get_labyrinth_state("pending_otc_offer")? {
                let mut offer: Value = serde_json::from_slice(&raw_offer)
                    .map_err(|e| MLSError::Internal(format!("parse pending_otc_offer: {e}")))?;
                let expires_at_ms = offer["expires_at_ms"].as_i64().unwrap_or(0);
                if ts >= expires_at_ms {
                    let _ = tx.delete_labyrinth_state_key("pending_otc_offer");
                    let _ = tx.delete_labyrinth_state_key("pending_otc_digits");
                    return Ok(Err(MLSError::InvalidState("OTC offer expired".into())));
                }
                let attempts = offer["attempts"].as_u64().unwrap_or(0);
                if attempts >= u64::from(labyrinth::otc::MAX_ATTEMPTS) {
                    let _ = tx.delete_labyrinth_state_key("pending_otc_offer");
                    let _ = tx.delete_labyrinth_state_key("pending_otc_digits");
                    return Ok(Err(MLSError::insufficient_permissions(
                        "OTC offer exceeded maximum attempts",
                    )));
                }
                let salt_bytes = hex::decode(
                    offer["salt_hex"].as_str().ok_or_else(|| {
                        MLSError::Internal("pending_otc_offer missing salt_hex".into())
                    })?,
                )
                .map_err(|e| MLSError::Internal(format!("decode OTC salt_hex: {e}")))?;
                let expected_digest = offer["code_digest_hex"]
                    .as_str()
                    .ok_or_else(|| {
                        MLSError::Internal("pending_otc_offer missing code_digest_hex".into())
                    })?
                    .to_owned();
                let candidate = match six_digit_code {
                    Some(provided) => labyrinth::otc::OneTimeCode::parse(provided)
                        .map_err(|_| MLSError::invalid_input("invalid 6-digit OTC code"))?
                        .as_str()
                        .to_owned(),
                    None => mem_digits
                        .as_ref()
                        .map(|z| z.as_str().to_owned())
                        .ok_or_else(|| {
                            MLSError::InvalidState(
                                "Active OTC offer requires six_digit_code after client restart"
                                    .into(),
                            )
                        })?,
                };
                let mut hasher = Sha256::new();
                hasher.update(b"catbird.otc.offer.v1\0");
                hasher.update(&salt_bytes);
                hasher.update(candidate.as_bytes());
                let candidate_digest = hex::encode(hasher.finalize());
                offer["attempts"] = json!(attempts.saturating_add(1));
                tx.put_labyrinth_state(
                    "pending_otc_offer",
                    &serde_json::to_vec(&offer).map_err(|e| MLSError::Internal(e.to_string()))?,
                    ts,
                )?;
                let digest_eq = candidate_digest.len() == expected_digest.len()
                    && bool::from(
                        candidate_digest
                            .as_bytes()
                            .ct_eq(expected_digest.as_bytes()),
                    );
                if !digest_eq {
                    return Ok(Err(MLSError::insufficient_permissions(
                        "OTC code does not match active offer",
                    )));
                }
                return Ok(Ok(Zeroizing::new(candidate)));
            }
            let Some(provided) = six_digit_code else {
                return Err(MLSError::InvalidState(
                    "No active OTC offer on this device; pass six_digit_code or call initiateOtcPairing first".into(),
                ));
            };
            let parsed = labyrinth::otc::OneTimeCode::parse(provided)
                .map_err(|_| MLSError::invalid_input("invalid 6-digit OTC code"))?;
            // P1 S6: persist reverse-flow 3-attempt counter per session in OPFS SQLite.
            let reverse_key = format!("otc_reverse_attempts:{session_id_hex}");
            let mut reverse_attempts = 0u64;
            if let Some(raw_rev) = tx.get_labyrinth_state(&reverse_key)? {
                if let Ok(rev_val) = serde_json::from_slice::<Value>(&raw_rev) {
                    let rev_exp = rev_val["expires_at_ms"].as_i64().unwrap_or(0);
                    if ts < rev_exp {
                        reverse_attempts = rev_val["attempts"].as_u64().unwrap_or(0);
                    }
                }
            }
            if reverse_attempts >= u64::from(labyrinth::otc::MAX_ATTEMPTS) {
                return Ok(Err(MLSError::insufficient_permissions(
                    "OTC reverse-flow session exceeded maximum attempts",
                )));
            }
            let next_rev = json!({
                "attempts": reverse_attempts.saturating_add(1),
                "expires_at_ms": ts.saturating_add(10 * 60 * 1000),
            });
            tx.put_labyrinth_state(
                &reverse_key,
                &serde_json::to_vec(&next_rev).map_err(|e| MLSError::Internal(e.to_string()))?,
                ts,
            )?;
            Ok(Ok(Zeroizing::new(parsed.as_str().to_owned())))
        })?;
        let digits = match resolved_digits {
            Ok(d) => d,
            Err(err) => {
                if db
                    .backend()
                    .get_labyrinth_state("pending_otc_offer")?
                    .is_none()
                {
                    *self.pending_otc_offer_digits.borrow_mut() = None;
                }
                return Err(err);
            }
        };

        let deps = self.wasm_archive_deps()?;
        let mailbox = deps.open_mailbox_store().map_err(wasm_archive_error)?;
        let mut session = match deps.clone().open().await.map_err(wasm_archive_error)? {
            Some(s) => s,
            None => deps.enable().await.map_err(wasm_archive_error)?,
        };
        session
            .respond_otc_session(&mailbox, session_id_hex, digits.as_str(), ts.max(0) as u64)
            .await
            .map_err(wasm_archive_error)?;
        self.save_wasm_archive_status(&session, false, false)
            .await?;
        let _ = db.write_tx(|tx| {
            let _ = tx.delete_labyrinth_state_key("pending_otc_offer");
            let _ = tx.delete_labyrinth_state_key("pending_otc_digits");
            let _ =
                tx.delete_labyrinth_state_key(&format!("otc_reverse_attempts:{session_id_hex}"));
            Ok(())
        });
        *self.pending_otc_offer_digits.borrow_mut() = None;
        Ok(())
    }

    pub(crate) async fn complete_live_otc_pairing_impl(
        &self,
        six_digit_code: &str,
    ) -> Result<OtcPairingCompletion, MLSError> {
        let parsed = labyrinth::otc::OneTimeCode::parse(six_digit_code)
            .map_err(|_| MLSError::invalid_input("invalid 6-digit OTC code"))?;
        let provided_digest: [u8; 32] = Sha256::digest(parsed.as_str().as_bytes()).into();
        let (session_id_hex, initiator, ek_len) = {
            let mut guard = self.pending_otc_initiator.borrow_mut();
            let Some(pending) = guard.as_ref() else {
                return Err(MLSError::InvalidState(
                    "No pending live OTC initiator session".into(),
                ));
            };
            if !bool::from(pending.code_digest.ct_eq(&provided_digest)) {
                return Err(MLSError::insufficient_permissions(
                    "OTC code does not match initiated session",
                ));
            }
            let pending = guard.take().expect("checked Some");
            (
                pending.session_id_hex,
                pending.initiator,
                pending.initiator_mlkem768_ek_len,
            )
        };
        let session_id = hex::decode(&session_id_hex)
            .map_err(|_| MLSError::Internal("invalid OTC session_id_hex".into()))?;
        let now_u64 = now_ms().max(0) as u64;
        let (session, new_epoch, kem_ct_len) = self
            .wasm_archive_deps()?
            .complete_otc_session(initiator, &session_id_hex, now_u64)
            .await
            .map_err(wasm_archive_error)?;
        let new_epoch_seq = self
            .persist_otc_pairing_epoch(&session, new_epoch, &session_id_hex)
            .await?;
        self.restore_archived_conversations_after_recovery("otc")
            .await;
        Ok(OtcPairingCompletion {
            session_id,
            initiator_mlkem768_ek_len: ek_len,
            responder_mlkem768_ct_len: kem_ct_len,
            new_epoch_seq,
        })
    }

    pub(crate) async fn rearchive_conversation_before_leave_impl(
        &self,
        conversation_id: &str,
    ) -> Result<u32, MLSError> {
        let _ = self.flush_labyrinth_queue_impl(Some(conversation_id)).await;
        self.pin_wasm_conversation(conversation_id)?;
        let deps = self.wasm_archive_deps()?;
        let Some(mut session) = deps.open().await.map_err(wasm_archive_error)? else {
            return Ok(0);
        };
        let archived = session
            .rearchive_before_leave(conversation_id)
            .await
            .map_err(wasm_archive_error)?;
        self.save_wasm_archive_status(&session, false, false)
            .await?;
        Ok(u32::try_from(archived).unwrap_or(u32::MAX))
    }

    async fn conversation_state_with_deletions(
        &self,
        token: &str,
        device: &str,
        cid: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Value, MLSError> {
        let mut after = 0_i64;
        let mut entries = Vec::new();
        loop {
            let prior = after;
            let cursor = after.to_string();
            let mut state = self
                .ds_signed_get(
                    token,
                    device,
                    "blue.catbird.chat.getConversationState",
                    &[
                        ("actorDeviceId", device),
                        ("conversationId", cid),
                        ("deletionsAfter", &cursor),
                    ],
                    signer,
                )
                .await?;
            let page = state["accountDeletions"].as_array_mut().ok_or_else(|| {
                MLSError::Cryptography("missing conversation deletion inventory".into())
            })?;
            if page.len() > 100 {
                return Err(MLSError::Cryptography(
                    "oversized deletion inventory page".into(),
                ));
            }
            for entry in page.drain(..) {
                after = entry["seq"]
                    .as_i64()
                    .filter(|seq| *seq > after && *seq <= 9_007_199_254_740_991)
                    .ok_or_else(|| {
                        MLSError::Cryptography("unordered deletion inventory page".into())
                    })?;
                entries.push(entry);
            }
            match state.get("deletionsCursor") {
                None => {
                    state["accountDeletions"] = Value::Array(entries);
                    return Ok(state);
                }
                Some(cursor_value) if cursor_value.as_i64() == Some(after) && after > prior => {}
                _ => {
                    return Err(MLSError::Cryptography(
                        "invalid deletion inventory cursor".into(),
                    ))
                }
            }
        }
    }

    async fn preverify_wasm_conversation_deletions(
        &self,
        conversation_id: &str,
    ) -> Result<PreverifiedConversationDeletions, MLSError> {
        let (session_token, device_id) = self.require_live_session()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let state = match self
            .conversation_state_with_deletions(&session_token, &device_id, conversation_id, &signer)
            .await
        {
            Ok(state) => state,
            Err(MLSError::InvalidState(code))
                if matches!(
                    code.as_str(),
                    "ConversationNotFound" | "NotEntitled" | "AccessOutsideMembershipInterval"
                ) =>
            {
                return Ok(PreverifiedConversationDeletions {
                    state: None,
                    deleted_dids: BTreeMap::new(),
                    verified_entries: BTreeSet::new(),
                });
            }
            Err(MLSError::Internal(msg))
                if msg.contains("ConversationNotFound")
                    || msg.contains("NotEntitled")
                    || msg.contains("AccessOutsideMembershipInterval") =>
            {
                return Ok(PreverifiedConversationDeletions {
                    state: None,
                    deleted_dids: BTreeMap::new(),
                    verified_entries: BTreeSet::new(),
                });
            }
            Err(error) => return Err(error),
        };
        let pinned = self
            .require_db_mls()?
            .backend()
            .get_conversation(conversation_id)?
            .map(|conversation| conversation.sequencer_did)
            .filter(|did| !did.is_empty());
        let candidate_sequencer = pinned.clone().or_else(|| {
            state["state"]["sequencerDid"]
                .as_str()
                .or_else(|| state["sequencerDid"].as_str())
                .filter(|did| !did.is_empty())
                .map(str::to_owned)
        });
        let mut preverified = BTreeMap::new();
        let mut verified_entries = BTreeSet::new();
        if let Some(sequencer) = candidate_sequencer {
            let deletions = state["accountDeletions"].as_array().ok_or_else(|| {
                MLSError::Cryptography("getConversationState is missing accountDeletions".into())
            })?;
            let mut ordered_deletions: Vec<&Value> = deletions.iter().collect();
            ordered_deletions.sort_by_key(|entry| entry["seq"].as_i64().unwrap_or(i64::MAX));
            for entry in ordered_deletions {
                let seq = entry["seq"]
                    .as_i64()
                    .filter(|seq| *seq >= 1)
                    .ok_or_else(|| {
                        MLSError::Cryptography("account deletion has no positive seq".into())
                    })?;
                if let Some(reason) = self
                    .process_account_deletion_with_persistence(
                        &session_token,
                        conversation_id,
                        &sequencer,
                        entry,
                        seq,
                        pinned.is_some(),
                    )
                    .await?
                {
                    if matches!(
                        reason,
                        UnverifiedDeletionReason::OtherConversation
                            | UnverifiedDeletionReason::Replayed
                    ) {
                        if pinned.is_some() {
                            verified_entries.insert((sequencer.clone(), seq));
                        }
                        continue;
                    }
                    if pinned.is_some() {
                        tracing::warn!(
                            conversation_id,
                            ?reason,
                            "archive restore blocked on unverified account deletion"
                        );
                        return Err(MLSError::InvalidState("ArchiveDeletionUnverified".into()));
                    }
                } else {
                    if pinned.is_some() {
                        verified_entries.insert((sequencer.clone(), seq));
                    }
                    if let Some(deleted_did) = entry["deletedDid"].as_str() {
                        if let Ok(write) = deletion_authority::parse_actor_write(entry) {
                            let ms = u64::try_from(write.signed_at_ms.max(0)).unwrap_or(0);
                            preverified
                                .entry(deleted_did.to_owned())
                                .and_modify(|prev: &mut u64| *prev = (*prev).min(ms))
                                .or_insert(ms);
                        }
                    }
                }
            }
        }
        Ok(PreverifiedConversationDeletions {
            state: Some(state),
            deleted_dids: preverified,
            verified_entries,
        })
    }

    async fn quarantine_listed_account_deletions(
        &self,
        conversation_id: &str,
        history: &[LoadedMessage],
        prefetched_state: Option<Value>,
        preverified_entries: &BTreeSet<(String, i64)>,
    ) -> Result<BTreeSet<String>, MLSError> {
        if history.is_empty() {
            return Ok(BTreeSet::new());
        }
        let pinned = self
            .require_db_mls()?
            .backend()
            .get_conversation(conversation_id)?
            .map(|conversation| conversation.sequencer_did)
            .filter(|did| !did.is_empty());
        let sequencer = pinned
            .clone()
            .or_else(|| {
                history
                    .iter()
                    .filter_map(|message| message.archived_receipt.as_ref())
                    .max_by_key(|receipt| receipt.signed.payload.seq)
                    .map(|receipt| receipt.signed.payload.sequencer_did.clone())
            })
            .ok_or_else(|| MLSError::InvalidState("ArchiveDeletionInventoryUnavailable".into()))?;
        let (session_token, device_id) = self.require_live_session()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let state = match prefetched_state {
            Some(state) => state,
            None => match self
                .conversation_state_with_deletions(
                    &session_token,
                    &device_id,
                    conversation_id,
                    &signer,
                )
                .await
            {
                Ok(state) => state,
                Err(MLSError::InvalidState(code))
                    if matches!(
                        code.as_str(),
                        "ConversationNotFound" | "NotEntitled" | "AccessOutsideMembershipInterval"
                    ) =>
                {
                    return Err(MLSError::InvalidState(
                        "ArchiveDeletionInventoryUnavailable".into(),
                    ));
                }
                Err(MLSError::Internal(msg))
                    if msg.contains("ConversationNotFound")
                        || msg.contains("NotEntitled")
                        || msg.contains("AccessOutsideMembershipInterval") =>
                {
                    return Err(MLSError::InvalidState(
                        "ArchiveDeletionInventoryUnavailable".into(),
                    ));
                }
                Err(error) => return Err(error),
            },
        };
        let deletions = state["accountDeletions"].as_array().ok_or_else(|| {
            MLSError::Cryptography("getConversationState is missing accountDeletions".into())
        })?;
        let mut ordered_deletions: Vec<&Value> = deletions.iter().collect();
        ordered_deletions.sort_by_key(|entry| entry["seq"].as_i64().unwrap_or(i64::MAX));
        let pinned_matches = pinned.as_deref() == Some(sequencer.as_str());
        for entry in ordered_deletions {
            let seq = entry["seq"]
                .as_i64()
                .filter(|seq| *seq >= 1)
                .ok_or_else(|| {
                    MLSError::Cryptography("account deletion has no positive seq".into())
                })?;
            if pinned_matches && preverified_entries.contains(&(sequencer.clone(), seq)) {
                continue;
            }
            if let Some(reason) = self
                .process_account_deletion_impl(
                    &session_token,
                    conversation_id,
                    &sequencer,
                    entry,
                    seq,
                )
                .await?
            {
                if !matches!(
                    reason,
                    UnverifiedDeletionReason::OtherConversation
                        | UnverifiedDeletionReason::Replayed
                ) {
                    tracing::warn!(
                        conversation_id,
                        ?reason,
                        "archive restore blocked on unverified account deletion"
                    );
                    return Err(MLSError::InvalidState("ArchiveDeletionUnverified".into()));
                }
            }
        }
        // A new deletion can follow an older verified one. Inspect every author's current
        // authenticated inventory, including our own account when other devices authored history.
        let senders: BTreeSet<&str> = history.iter().filter_map(|m| m.sender.as_deref()).collect();
        let mut tombstoned_dids = BTreeSet::new();
        let mut sender_stream = stream::iter(senders)
            .map(|sender_did| {
                let session_token = session_token.clone();
                async move {
                    let tombstoned = self
                        .verify_foreign_sender_pds_deletion_wasm(
                            &session_token,
                            conversation_id,
                            sender_did,
                        )
                        .await?;
                    Ok::<(String, bool), MLSError>((sender_did.to_owned(), tombstoned))
                }
            })
            .buffer_unordered(MAX_CONCURRENT_SENDER_PROOFS);
        while let Some(result) = sender_stream.next().await {
            let (sender_did, tombstoned) = result?;
            if tombstoned {
                tombstoned_dids.insert(sender_did);
            }
        }
        Ok(tombstoned_dids)
    }

    async fn list_pds_revocations_or_tombstone_wasm(
        &self,
        pds_endpoint: &str,
        did: &str,
        expected_count: usize,
    ) -> Result<Option<Vec<Value>>, MLSError> {
        let base = pds_endpoint.trim_end_matches('/');
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        let mut all_records = Vec::new();
        for page_idx in 0..=expected_count {
            let mut url = format!(
                "{base}/xrpc/com.atproto.repo.listRecords?repo={}&collection={}&limit={}",
                chat_wire::urlencode_form_component(did),
                chat_wire::urlencode_form_component(
                    deletion_authority::DEVICE_REVOCATION_COLLECTION,
                ),
                chat_wire::PDS_LIST_RECORDS_PAGE_LIMIT,
            );
            if let Some(ref c) = cursor {
                url.push_str(&format!(
                    "&cursor={}",
                    chat_wire::urlencode_form_component(c)
                ));
            }
            let out = super::wasm_client_sync::send_bounded_http(
                self.http.get(&url).fetch_cache_no_store(),
                catbird_mls::labyrinth::repo_proof::MAX_CAR_ARCHIVE_BYTES,
                crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
                crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
            )
            .await
            .map_err(|_| MLSError::InvalidState("ArchiveDeletionInventoryUnavailable".into()))?;
            let status = out.status;
            let bytes = out.body;
            if status >= 400 {
                let err_code = serde_json::from_slice::<Value>(&bytes)
                    .ok()
                    .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned));
                if matches!(status, 400 | 404)
                    && matches!(err_code.as_deref(), Some("RepoNotFound" | "RepoTakendown"))
                {
                    return Ok(None);
                }
                return Err(MLSError::InvalidState(
                    "ArchiveDeletionInventoryUnavailable".into(),
                ));
            }
            let (page_records, next_cursor) = chat_wire::parse_pds_list_records_page(
                did,
                deletion_authority::DEVICE_REVOCATION_COLLECTION,
                &bytes,
            )?;
            let empty = page_records.is_empty();
            all_records.extend(page_records);
            if all_records.len() > expected_count || (empty && next_cursor.is_some()) {
                return Err(MLSError::InvalidState(
                    "ArchiveDeletionInventoryUnavailable".into(),
                ));
            }
            match next_cursor {
                None => return Ok(Some(all_records)),
                Some(next) => {
                    if !seen_cursors.insert(next.clone()) || page_idx == expected_count {
                        return Err(MLSError::InvalidState(
                            "ArchiveDeletionInventoryUnavailable".into(),
                        ));
                    }
                    cursor = Some(next);
                }
            }
        }
        Ok(Some(all_records))
    }

    async fn verify_foreign_sender_pds_deletion_wasm(
        &self,
        session_token: &str,
        conversation_id: &str,
        sender_did: &str,
    ) -> Result<bool, MLSError> {
        let Some(doc_bytes) = self
            .resolve_did_document(session_token, sender_did)
            .await
            .ok()
            .flatten()
        else {
            return Err(MLSError::InvalidState(
                "ArchiveDeletionInventoryUnavailable".into(),
            ));
        };
        let Some(pds_endpoint) =
            chat_wire::extract_pds_endpoint_from_did_doc(&doc_bytes, sender_did)
        else {
            return Err(MLSError::InvalidState(
                "ArchiveDeletionInventoryUnavailable".into(),
            ));
        };
        let unavailable = || MLSError::InvalidState("ArchiveDeletionInventoryUnavailable".into());
        let atproto_key = DidDocument::parse_json(sender_did, &doc_bytes)
            .ok()
            .and_then(|doc| {
                doc.atproto_key
                    .as_ref()
                    .and_then(crate::wasm_util::repo_signing_key)
            })
            .ok_or_else(unavailable)?;
        let repo_url = |method: &str| {
            format!(
                "{}/xrpc/com.atproto.sync.{method}?did={}",
                pds_endpoint.trim_end_matches('/'),
                chat_wire::urlencode_form_component(sender_did)
            )
        };
        let head_out = super::wasm_client_sync::send_bounded_http(
            self.http
                .get(repo_url("getLatestCommit"))
                .fetch_cache_no_store(),
            64 * 1024,
            64 * 1024,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|_| unavailable())?;
        let status = head_out.status;
        let head = head_out.body;
        if Self::is_pds_repo_tombstone_response(status, &head) {
            return Ok(true);
        }
        if !(200..300).contains(&status) {
            return Err(unavailable());
        }
        let head: Value = serde_json::from_slice(&head).map_err(|_| unavailable())?;
        let cid = head["cid"].as_str().ok_or_else(unavailable)?;
        let rev = head["rev"].as_str().ok_or_else(unavailable)?;
        // Walk only Merkle search tree branches intersecting the revocation collection.
        // Older personal data servers may only support exporting a bounded full repository.
        let mut inventory = catbird_mls::labyrinth::repo_proof::RevocationInventory::new(
            sender_did,
            cid,
            rev,
            &atproto_key,
        )
        .map_err(|_| unavailable())?;
        let mut first_block = true;
        let proven = loop {
            let wanted = inventory.wanted_blocks();
            if wanted.is_empty() {
                break inventory.finish().map_err(|_| unavailable())?;
            }
            let batch_len = wanted.len().min(MAX_GET_BLOCKS_CIDS_PER_REQUEST);
            let mut url = repo_url("getBlocks");
            for block in &wanted[..batch_len] {
                url.push_str("&cids=");
                url.push_str(&chat_wire::urlencode_form_component(block));
            }
            let block_out = super::wasm_client_sync::send_bounded_http(
                self.http.get(url).fetch_cache_no_store(),
                catbird_mls::labyrinth::repo_proof::MAX_CAR_ARCHIVE_BYTES,
                64 * 1024,
                crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
            )
            .await
            .map_err(|_| unavailable())?;
            let status = block_out.status;
            let bytes = block_out.body;
            let unsupported = matches!(status, 404 | 405 | 501)
                || (status == 400
                    && serde_json::from_slice::<Value>(&bytes)
                        .ok()
                        .is_some_and(|v| {
                            matches!(
                                v["error"].as_str(),
                                Some("MethodNotImplemented" | "XRPCNotSupported")
                            )
                        }));
            if first_block && unsupported {
                let repo_out = super::wasm_client_sync::send_bounded_http(
                    self.http.get(repo_url("getRepo")).fetch_cache_no_store(),
                    catbird_mls::labyrinth::repo_proof::MAX_CAR_ARCHIVE_BYTES,
                    64 * 1024,
                    crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
                )
                .await
                .map_err(|_| unavailable())?;
                if !(200..300).contains(&repo_out.status) {
                    return Err(unavailable());
                }
                let bytes = repo_out.body;
                break catbird_mls::labyrinth::repo_proof::verify_revocation_inventory(
                    &bytes,
                    sender_did,
                    cid,
                    rev,
                    &atproto_key,
                )
                .map_err(|_| unavailable())?;
            }
            if !(200..300).contains(&status) {
                return Err(unavailable());
            }
            let used = inventory.ingest_blocks(&bytes).map_err(|_| unavailable())?;
            if used == 0 {
                return Err(unavailable());
            }
            first_block = false;
        };
        self.observe_pds_repo_rev_floor_wasm(sender_did, rev, cid)?;
        let records = self
            .list_pds_revocations_or_tombstone_wasm(&pds_endpoint, sender_did, proven.len())
            .await?
            .ok_or_else(unavailable)?;
        let rev_prefix = format!(
            "at://{sender_did}/{}/",
            deletion_authority::DEVICE_REVOCATION_COLLECTION
        );
        let mut listed = BTreeMap::new();
        for record in &records {
            let key = record["uri"]
                .as_str()
                .and_then(|uri| uri.strip_prefix(&rev_prefix))
                .filter(|k| !k.is_empty() && !k.contains('/'))
                .ok_or_else(unavailable)?;
            let cid = record["cid"].as_str().ok_or_else(unavailable)?;
            if listed.insert(key.to_owned(), cid.to_owned()).is_some() {
                return Err(unavailable());
            }
        }
        if listed != proven.into_iter().collect() {
            return Err(unavailable());
        }
        let applied = self
            .require_db_mls()?
            .backend()
            .get_labyrinth_state(&chat_wire::account_deletion_key(
                conversation_id,
                sender_did,
            ))?
            .and_then(|bytes| AppliedAccountDeletion::decode(&bytes));
        for rec_entry in &records {
            let rkey = rec_entry["uri"]
                .as_str()
                .and_then(|uri| uri.strip_prefix(&rev_prefix))
                .ok_or_else(unavailable)?;
            let val = rec_entry.get("value").ok_or_else(unavailable)?;
            let rev_cid = rec_entry["cid"].as_str().ok_or_else(unavailable)?;
            let (value_cid, _) =
                catbird_mls::labyrinth::repo_proof::encode_atproto_json_record_dagcbor(val)
                    .map_err(|_| unavailable())?;
            if value_cid.to_string() != rev_cid {
                return Err(unavailable());
            }
            let is_self_deletion = val.get("actorDeviceId").and_then(Value::as_str) == Some(rkey)
                && val.get("targetDeviceId").and_then(Value::as_str) == Some(rkey)
                && val.get("reason").and_then(Value::as_str).is_some_and(|r| {
                    r.starts_with(deletion_authority::DELETE_ACCOUNT_DATA_REVOCATION_REASON_PREFIX)
                });
            if !is_self_deletion {
                continue;
            }
            let revocation_car = self
                .fetch_pds_record_car_wasm(
                    &pds_endpoint,
                    sender_did,
                    deletion_authority::DEVICE_REVOCATION_COLLECTION,
                    rkey,
                    deletion_authority::MAX_REVOCATION_PROOF_BYTES,
                )
                .await
                .map_err(|_| {
                    MLSError::InvalidState("ArchiveDeletionInventoryUnavailable".into())
                })?;
            let (_, rev_rev) =
                catbird_mls::labyrinth::repo_proof::verify_car_record_json_match_with_rev(
                    &revocation_car,
                    sender_did,
                    deletion_authority::DEVICE_REVOCATION_COLLECTION,
                    rkey,
                    Some(rev_cid),
                    val,
                    &atproto_key,
                )
                .map_err(|_| MLSError::InvalidState("ArchiveDeletionUnverified".into()))?;
            self.observe_pds_repo_rev_floor_wasm(
                sender_did,
                &rev_rev,
                &format!(
                    "at://{sender_did}/{}/{rkey}",
                    deletion_authority::DEVICE_REVOCATION_COLLECTION
                ),
            )?;
            let device_car = self
                .fetch_pds_record_car_wasm(
                    &pds_endpoint,
                    sender_did,
                    deletion_authority::DEVICE_RECORD_COLLECTION,
                    rkey,
                    deletion_authority::MAX_REVOCATION_PROOF_BYTES,
                )
                .await
                .map_err(|_| {
                    MLSError::InvalidState("ArchiveDeletionInventoryUnavailable".into())
                })?;
            let (_, dev_rev) =
                catbird_mls::labyrinth::repo_proof::verify_car_record_proof_with_rev(
                    &device_car,
                    sender_did,
                    deletion_authority::DEVICE_RECORD_COLLECTION,
                    rkey,
                    &atproto_key,
                )
                .map_err(|_| MLSError::InvalidState("ArchiveDeletionUnverified".into()))?;
            self.observe_pds_repo_rev_floor_wasm(
                sender_did,
                &dev_rev,
                &format!(
                    "at://{sender_did}/{}/{rkey}",
                    deletion_authority::DEVICE_RECORD_COLLECTION
                ),
            )?;
            let deletion = deletion_authority::verify_foreign_self_deletion_from_cars(
                &device_car,
                &revocation_car,
                sender_did,
                rkey,
                &doc_bytes,
            )
            .ok_or_else(|| MLSError::InvalidState("ArchiveDeletionUnverified".into()))?;
            if !applied
                .as_ref()
                .and_then(|marker| marker.operation(&deletion.operation_id))
                .is_some_and(|op| op.actor_device_id == deletion.actor_device_id)
            {
                return Err(MLSError::InvalidState("ArchiveDeletionUnverified".into()));
            }
        }
        Ok(false)
    }

    pub(crate) async fn verify_and_reindex_history_impl(
        &self,
        conversation_id: &str,
    ) -> Result<u32, MLSError> {
        self.pin_wasm_conversation(conversation_id)?;
        let preverified = self
            .preverify_wasm_conversation_deletions(conversation_id)
            .await?;
        let deps = self.wasm_archive_deps_preverified(preverified.deleted_dids)?;
        let mut session = deps
            .open()
            .await
            .map_err(wasm_archive_error)?
            .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))?;
        let page = session
            .load_history(conversation_id, TimeRange::ALL)
            .await
            .map_err(wasm_archive_error)?;
        if page.undecryptable != 0 {
            return Err(MLSError::Cryptography(
                "conversation archive contains corrupt or unverified frames".into(),
            ));
        }
        let mut history = page.messages;
        let tombstoned_dids = self
            .quarantine_listed_account_deletions(
                conversation_id,
                &history,
                preverified.state,
                &preverified.verified_entries,
            )
            .await?;
        let db = self.require_db_mls()?;
        hide_deleted_accounts_wasm(db, conversation_id, &tombstoned_dids, &mut history)?;
        // Older generations may have a different group and Space. Their
        // receipts still need verification against the stored v6 binding.
        let convo = db.backend().get_conversation(conversation_id)?;
        for message in &history {
            let current = convo.as_ref().filter(|c| {
                message
                    .archived_receipt
                    .as_ref()
                    .is_some_and(|r| Some(r.generation) == u64::try_from(c.generation).ok())
            });
            catbird_mls::verify_loaded_message_mls_binding(
                message,
                current.map(|c| c.group_id.as_slice()),
                current.and_then(|c| c.space_uri.as_deref()),
                None,
            )?;
        }
        let copies = wasm_restore_copies(conversation_id, &self.account_did, history)?;
        let ts = now_ms();
        db.write_tx(|tx| {
            let mut chosen_by_id = BTreeMap::new();
            for group in copies.values() {
                let message_id = &group[0].0.message_id;
                let local = tx.get_message(message_id)?;
                let evidence = tx.get_labyrinth_state(
                    &format!("native.message:{conversation_id}:{message_id}"),
                )?;
                let gap_key = chat_wire::undecryptable_evidence_key(conversation_id, message_id);
                let gap = local.is_some() && tx.get_labyrinth_state(&gap_key)?.is_some();
                let local_anchor = local.as_ref().filter(|_| evidence.is_some() || gap);
                let mut selected = select_wasm_restore_copy(group, local_anchor, gap);
                if selected.is_none() {
                    // Older reindexers could persist valid evidence next to stale display
                    // attribution. Bind that exact verified receipt to a fresh archive copy.
                    let receipt = evidence.as_deref()
                        .map(serde_json::from_slice::<WasmArchiveEvidence>).transpose()?
                        .and_then(|e| e.sequencer_receipt_json)
                        .as_deref().map(serde_json::from_str::<chat_wire::StoredArchivedReceipt>)
                        .transpose()?;
                    if let Some(receipt) = receipt {
                        selected = group.iter().find(|(row, _, archived)| {
                            *archived == receipt && local.as_ref().is_some_and(|display| {
                                chat_wire::archive_frame_matches_local_plaintext(
                                    &display.plaintext_json, &row.plaintext_json,
                                )
                            })
                        });
                    }
                }
                if let Some(copy) = selected {
                    chosen_by_id.insert(message_id.clone(), copy);
                }
            }
            // Preserve authenticated gap placeholders. Check old
            // archive evidence against display attribution even when the remote copy expired.
            tx.exec_with_text_params(
                "WITH local AS (
                    SELECT m.message_id AS mid, m.seq, m.epoch, m.sender_did, m.sender_device_id,
                        m.is_own, hex(m.group_id) AS gid, e.state_key AS evidence,
                        json_extract(CAST(e.value_bytes AS TEXT), '$.sequencer_receipt_json') AS r
                    FROM messages m LEFT JOIN labyrinth_state e
                        ON e.state_key = 'native.message:' || ?1 || ':' || m.message_id
                    WHERE m.conversation_id = ?1
                 )
                 DELETE FROM messages WHERE conversation_id = ?1 AND message_id IN (
                    SELECT mid FROM local WHERE (
                      evidence IS NULL AND NOT EXISTS (SELECT 1 FROM labyrinth_state
                        WHERE state_key IN ('native.undecryptable:' || ?1 || ':' || mid,
                                            'native.unavailable:' || ?1 || ':' || mid))
                    ) OR (r IS NOT NULL AND (
                      seq != json_extract(r, '$.seq') OR epoch != json_extract(r, '$.epoch')
                      OR sender_did || '#' || sender_device_id != json_extract(r, '$.sender_device_did_url')
                      OR is_own != (sender_did = ?2) OR gid != (
                        SELECT group_concat(printf('%02X', value), '') FROM json_each(r, '$.group_id'))
                    ))
                 )",
                &[(1, conversation_id), (2, &self.account_did)],
            ).map_err(|e| MLSError::Internal(e.to_string()))?;
            let channel_policy_ctx = {
                let is_channel = tx
                    .get_account_meta(&crate::security_policy::conversation_kind_key(
                        conversation_id,
                    ))?
                    .is_some_and(|k| k == "channel");
                let stored_binding = tx
                    .get_group_metadata(conversation_id)?
                    .as_ref()
                    .map(chat_wire::group_metadata_v1_from_row)
                    .and_then(|meta| meta.workspace_binding);
                let timeline_raw = tx.get_account_meta(
                    &catbird_mls::workspaces::channel_role_timeline_key(conversation_id),
                )?;
                if is_channel || stored_binding.is_some() || timeline_raw.is_some() {
                    let timeline = timeline_raw
                        .and_then(|raw| {
                            serde_json::from_str::<catbird_mls::workspaces::ChannelRoleTimeline>(
                                &raw,
                            )
                            .ok()
                        })
                        .unwrap_or_default();
                    let fallback_policy = stored_binding
                        .map(|b| b.post_policy)
                        .unwrap_or(catbird_mls::metadata::ChannelPostPolicy::AllMembers);
                    let stored_roster =
                        crate::wasm_client_sync::stored_roster(tx, conversation_id)?;
                    Some((timeline, fallback_policy, stored_roster))
                } else {
                    None
                }
            };
            let mut count = 0u32;
            for (row, evidence, _) in chosen_by_id.into_values() {
                let local_deleted_key = crate::interaction_wire::local_deleted_message_key(
                    conversation_id,
                    &row.message_id,
                );
                if tx.get_account_meta(&local_deleted_key)?.is_some() {
                    continue;
                }
                if let Some((ref timeline, fallback_policy, ref stored_roster)) = channel_policy_ctx
                {
                    let fallback_role =
                        chat_wire::active_roster_role(stored_roster.as_ref(), &row.sender_did);
                    if matches!(
                        timeline.evaluate_archived_post_at_seq(
                            &row.sender_did,
                            row.seq,
                            fallback_policy,
                            fallback_role,
                        ),
                        catbird_mls::workspaces::PostPolicyCheckOutcome::Rejected { .. }
                    ) {
                        continue;
                    }
                }
                let existing = tx.get_message(&row.message_id)?;
                let gap_key =
                    chat_wire::undecryptable_evidence_key(conversation_id, &row.message_id);
                let gap = existing.is_some() && tx.get_labyrinth_state(&gap_key)?.is_some();
                let mut evidence = evidence.clone();
                if existing.is_none() || gap {
                    tx.insert_message(row)?;
                } else if let Some(ref existing_row) = existing {
                    evidence.plaintext_json = Some(existing_row.plaintext_json.clone());
                }
                if gap {
                    tx.delete_labyrinth_state_key(&gap_key)?;
                }
                tx.put_labyrinth_state(
                    &format!("native.message:{conversation_id}:{}", row.message_id),
                    &serde_json::to_vec(&evidence)
                        .map_err(|e| MLSError::Internal(e.to_string()))?,
                    ts,
                )?;
                count = count.saturating_add(1);
            }
            Ok(count)
        })
    }

    /// Loads, verifies, and stores archived history from `OwnerMailbox` (and the conversation
    /// Space when entitled) for a single conversation, mirroring desktop
    /// `CatbirdMlsClient::restore_conversation_from_owner_mailbox`.
    pub(crate) async fn restore_conversation_from_owner_mailbox_impl(
        &self,
        conversation_id: &str,
    ) -> Result<u32, MLSError> {
        let conversation_id = conversation_id.trim();
        if conversation_id.is_empty() {
            return Err(MLSError::invalid_input("conversation_id is required"));
        }
        let _guard = self.archive_flush.lock().await;
        self.pin_wasm_conversation(conversation_id)?;
        let local_has_self = {
            let db = self.require_db_mls()?;
            match db.backend().get_conversation(conversation_id)? {
                Some(convo) => {
                    let provider = db.openmls_provider()?;
                    match MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    {
                        Some(_) => match self.cached_epoch_roster(&convo.group_id, convo.epoch) {
                            Ok(roster) => Some(
                                roster
                                    .member_dids
                                    .iter()
                                    .any(|did| did == &self.account_did),
                            ),
                            Err(MLSError::GroupNotFound { .. }) => None,
                            Err(err) => return Err(err),
                        },
                        None => None,
                    }
                }
                None => None,
            }
        };
        let preverified = self
            .preverify_wasm_conversation_deletions(conversation_id)
            .await?;
        let deps = self.wasm_archive_deps_preverified(preverified.deleted_dids)?;
        // A verified local roster that excludes this account is sufficient removal proof.
        // Without MLS state, the home DS's ConversationNotFound or NotEntitled is only a lead
        // (`Some(conversation_unknown)`): authenticated owner evidence must pin the
        // conversation Space, and that Space's own authority must deny this account.
        let (owner_only, denial_lead) = match local_has_self {
            Some(has_self) => (!has_self, None),
            None => match deps
                .transport
                .query(
                    "blue.catbird.chat.getConversationState",
                    &[("conversationId", conversation_id.to_owned())],
                )
                .await
            {
                Ok(_) => (false, None),
                Err(error)
                    if matches!(error.status, 400 | 404)
                        && error.error.as_deref() == Some("ConversationNotFound") =>
                {
                    (false, Some(true))
                }
                Err(error)
                    if error.status == 400 && error.error.as_deref() == Some("NotEntitled") =>
                {
                    (false, Some(false))
                }
                Err(error) => {
                    return Err(MLSError::Internal(map_xrpc_error(error).to_string()));
                }
            },
        };
        let mut session = deps
            .open()
            .await
            .map_err(wasm_archive_error)?
            .ok_or_else(|| MLSError::InvalidState("archive is not enrolled".into()))?;
        let mut history = if owner_only {
            let page = session
                .load_owner_history_page(conversation_id)
                .await
                .map_err(wasm_archive_error)?;
            if page.undecryptable != 0 {
                return Err(MLSError::Cryptography(
                    "conversation archive contains corrupt or unverified frames".into(),
                ));
            }
            page.messages
        } else {
            if let Some(conversation_unknown) = denial_lead {
                let page = session
                    .load_owner_history_page(conversation_id)
                    .await
                    .map_err(wasm_archive_error)?;
                if conversation_unknown && page.messages.is_empty() {
                    return Ok(0);
                }
                self.pin_wasm_conversation_from_owner_history(conversation_id, &page.messages)?;
                self.space_credential_cache.borrow_mut().clear();
                self.invalidate_archive_inventories();
            }
            let page = session
                .load_history(conversation_id, TimeRange::ALL)
                .await
                .map_err(wasm_archive_error)?;
            if denial_lead.is_some() && page.space_readable {
                return Err(MLSError::InvalidState("ArchiveRemovalUnverified".into()));
            }
            if page.undecryptable != 0 {
                return Err(MLSError::Cryptography(
                    "conversation archive contains corrupt or unverified frames".into(),
                ));
            }
            page.messages
        };
        let tombstoned_dids = self
            .quarantine_listed_account_deletions(
                conversation_id,
                &history,
                preverified.state,
                &preverified.verified_entries,
            )
            .await?;
        let db = self.require_db_mls()?;
        hide_deleted_accounts_wasm(db, conversation_id, &tombstoned_dids, &mut history)?;
        let convo = db.backend().get_conversation(conversation_id)?;
        for message in &history {
            let current = convo.as_ref().filter(|c| {
                message
                    .archived_receipt
                    .as_ref()
                    .is_some_and(|r| Some(r.generation) == u64::try_from(c.generation).ok())
            });
            catbird_mls::verify_loaded_message_mls_binding(
                message,
                current.map(|c| c.group_id.as_slice()),
                current.and_then(|c| c.space_uri.as_deref()),
                None,
            )?;
        }
        let copies = wasm_restore_copies(conversation_id, &self.account_did, history)?;
        let ts = now_ms();
        db.write_tx(|tx| {
            let mut chosen = Vec::new();
            for group in copies.values() {
                let message_id = &group[0].0.message_id;
                let local = tx
                    .get_message(message_id)?
                    .filter(|m| m.conversation_id == conversation_id);
                let mut gap_key = None;
                for key in [
                    chat_wire::undecryptable_evidence_key(conversation_id, message_id),
                    chat_wire::unavailable_message_key(conversation_id, message_id),
                ] {
                    if gap_key.is_none() && tx.get_labyrinth_state(&key)?.is_some() {
                        gap_key = Some(key);
                    }
                }
                let gap = local.is_some() && gap_key.is_some();
                if let Some(copy) = select_wasm_restore_copy(group, local.as_ref(), gap) {
                    chosen.push((
                        copy,
                        local.is_none() || gap,
                        if gap { gap_key } else { None },
                    ));
                }
            }
            chosen.sort_by(|((a, _, _), _, _), ((b, _, _), _, _)| {
                a.seq
                    .cmp(&b.seq)
                    .then_with(|| a.message_id.cmp(&b.message_id))
            });
            let channel_policy_ctx = {
                let is_channel = tx
                    .get_account_meta(&crate::security_policy::conversation_kind_key(
                        conversation_id,
                    ))?
                    .is_some_and(|k| k == "channel");
                let stored_binding = tx
                    .get_group_metadata(conversation_id)?
                    .as_ref()
                    .map(chat_wire::group_metadata_v1_from_row)
                    .and_then(|meta| meta.workspace_binding);
                let timeline_raw = tx.get_account_meta(
                    &catbird_mls::workspaces::channel_role_timeline_key(conversation_id),
                )?;
                if is_channel || stored_binding.is_some() || timeline_raw.is_some() {
                    let timeline = timeline_raw
                        .and_then(|raw| {
                            serde_json::from_str::<catbird_mls::workspaces::ChannelRoleTimeline>(
                                &raw,
                            )
                            .ok()
                        })
                        .unwrap_or_default();
                    let fallback_policy = stored_binding
                        .map(|b| b.post_policy)
                        .unwrap_or(catbird_mls::metadata::ChannelPostPolicy::AllMembers);
                    let stored_roster =
                        crate::wasm_client_sync::stored_roster(tx, conversation_id)?;
                    Some((timeline, fallback_policy, stored_roster))
                } else {
                    None
                }
            };
            let mut count = 0u32;
            for ((row, evidence, _), write, gap_key) in &chosen {
                let local_deleted_key = crate::interaction_wire::local_deleted_message_key(
                    conversation_id,
                    &row.message_id,
                );
                if tx.get_account_meta(&local_deleted_key)?.is_some() {
                    continue;
                }
                if let Some((ref timeline, fallback_policy, ref stored_roster)) = channel_policy_ctx
                {
                    let fallback_role =
                        chat_wire::active_roster_role(stored_roster.as_ref(), &row.sender_did);
                    if matches!(
                        timeline.evaluate_archived_post_at_seq(
                            &row.sender_did,
                            row.seq,
                            fallback_policy,
                            fallback_role,
                        ),
                        catbird_mls::workspaces::PostPolicyCheckOutcome::Rejected { .. }
                    ) {
                        continue;
                    }
                }
                if *write {
                    tx.insert_message(row)?;
                    count = count.saturating_add(1);
                }
                if let Some(gk) = gap_key {
                    tx.delete_labyrinth_state_key(gk)?;
                }
                tx.put_labyrinth_state(
                    &format!("native.message:{conversation_id}:{}", row.message_id),
                    &serde_json::to_vec(evidence).map_err(|e| MLSError::Internal(e.to_string()))?,
                    ts,
                )?;
            }
            // Archive recovery does not create MLS state or advance a live delivery cursor,
            // but materializes local conversation metadata so restored history can be displayed.
            if tx.get_conversation(conversation_id)?.is_none() {
                if let Some(((row, _, receipt), _, _)) = chosen.last() {
                    tx.upsert_conversation(&ConversationRow {
                        conversation_id: conversation_id.into(),
                        group_id: row.group_id.clone(),
                        generation: i64::try_from(receipt.generation).map_err(|_| {
                            MLSError::Cryptography("archive generation overflow".into())
                        })?,
                        epoch: row.epoch,
                        last_seq: 0,
                        sequencer_did: receipt.sequencer_did.clone(),
                        space_uri: None,
                        title: None,
                        unread_count: 0,
                        updated_at_ms: ts,
                    })?;
                }
            }
            Ok(count)
        })
    }

    /// Re-checks `mls-ds` device approval status if this device is still locally marked
    /// `pending_approval`. Returns `true` if the device is still `pending_approval`.
    async fn refresh_pending_device_approval_if_needed(&self) -> bool {
        if !self.is_device_pending_approval_impl().unwrap_or(false) {
            return false;
        }
        if let (Some((session_token, canonical_dev_id)), Ok((signer, _))) = (
            self.live_session(),
            self.load_enrolled_signer_and_auth_gen(),
        ) {
            let _ = self
                .enroll_device_live(&session_token, &canonical_dev_id, &signer)
                .await;
        }
        self.is_device_pending_approval_impl().unwrap_or(false)
    }

    /// Discovers existing conversations across live DS inventory (`sync()` -> `conversation_kind:*`),
    /// local conversations, and personal `OwnerMailbox` read states, then pulls & decrypts their
    /// archived Labyrinth message batches into local OPFS SQLite.
    pub(crate) async fn restore_archived_conversations_impl(
        &self,
    ) -> Result<LabyrinthArchiveRestoreSummary, MLSError> {
        let mut summary = LabyrinthArchiveRestoreSummary::default();

        // Step 0: Device approval gating (matches desktop `TauriMlsManager::restore_archived_conversations`).
        if self.refresh_pending_device_approval_if_needed().await {
            let dev_label = if self.device_id.trim().is_empty() {
                "this device"
            } else {
                self.device_id.trim()
            };
            summary.errors.push(format!(
                "Device {dev_label} is waiting for approval. Open Catbird on a device you already use, go to Settings, then Account & Security, then Devices, and approve {dev_label}. Then tap Sync now."
            ));
        } else if let Err(err) = self.sync_impl().await {
            // Step 1: Run live sync so `blue.catbird.chat.getConversations` populates
            // `conversation_kind:<cid>` for active conversations and processes pending Welcomes.
            summary.errors.push(format!("sync: {err}"));
        }

        // Step 2: Gather candidate conversation IDs from all authoritative sources.
        let (local_ids, meta_keys) = {
            let db = self.require_db_mls()?;
            let local_ids: Vec<String> = db
                .backend()
                .list_conversations(None, 500)
                .unwrap_or_default()
                .into_iter()
                .map(|row| row.conversation_id)
                .collect();
            let meta_keys: Vec<String> = db
                .backend()
                .list_account_meta_prefix("conversation_kind:")
                .unwrap_or_default()
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            (local_ids, meta_keys)
        };
        let read_state_ids: Vec<String> = match self.list_read_states_if_enrolled_impl().await {
            Ok(states) => states.into_iter().map(|s| s.conversation_id).collect(),
            Err(err) => {
                summary.errors.push(format!("list_read_states: {err}"));
                Vec::new()
            }
        };

        let candidates =
            collect_archive_candidate_conversation_ids(local_ids, meta_keys, read_state_ids);
        summary.conversations_discovered = candidates.len() as u32;

        // Step 3: Pull & decrypt archive history for each discovered conversation.
        for cid in candidates {
            match self
                .restore_conversation_from_owner_mailbox_impl(&cid)
                .await
            {
                Ok(restored) => {
                    if restored > 0 {
                        summary.conversations_restored =
                            summary.conversations_restored.saturating_add(1);
                        summary.messages_restored =
                            summary.messages_restored.saturating_add(restored);
                    }
                }
                Err(err) => {
                    summary.errors.push(format!("{cid}: {err}"));
                }
            }
        }

        Ok(summary)
    }

    /// Lists `OwnerMailbox` read states only when the archive is already enrolled (`open()`),
    /// avoiding unintended `enable()` / directory-epoch publication on unapproved devices.
    async fn list_read_states_if_enrolled_impl(
        &self,
    ) -> Result<Vec<MailboxReadStateRecord>, MLSError> {
        let Some(mut session) = self
            .wasm_archive_deps()?
            .open()
            .await
            .map_err(wasm_archive_error)?
        else {
            return Ok(Vec::new());
        };
        let list = session
            .list_read_states()
            .await
            .map_err(wasm_archive_error)?;
        let records: Vec<MailboxReadStateRecord> = list
            .into_iter()
            .map(|s| MailboxReadStateRecord {
                conversation_id: s.conversation_id,
                read_through_seq: s.read_through_seq,
                updated_at: s.updated_at,
            })
            .collect();
        {
            let mut cache = self.last_read_states.borrow_mut();
            for rec in &records {
                cache.insert(rec.conversation_id.clone(), rec.clone());
            }
        }
        Ok(records)
    }

    async fn restore_archived_conversations_after_recovery(&self, flow: &str) {
        let has_pending_directory_epoch = self
            .require_db_mls()
            .ok()
            .and_then(|db| {
                db.backend()
                    .get_labyrinth_state("status_json")
                    .ok()
                    .flatten()
            })
            .and_then(|raw| serde_json::from_slice::<LabyrinthBackupStatus>(&raw).ok())
            .and_then(|st| st.pending_directory_epoch)
            .is_some();
        if self.is_device_pending_approval_impl().unwrap_or(false) || has_pending_directory_epoch {
            tracing::info!(
                flow,
                "deferring post-recovery archive restore while device approval or directory publication is still pending"
            );
            return;
        }
        match self.restore_archived_conversations_impl().await {
            Ok(summary) => {
                tracing::info!(
                    flow,
                    discovered = summary.conversations_discovered,
                    restored_convos = summary.conversations_restored,
                    restored_msgs = summary.messages_restored,
                    errors = ?summary.errors,
                    "post-recovery archive restore finished"
                );
            }
            Err(err) => {
                tracing::warn!(flow, %err, "post-recovery archive restore warning");
            }
        }
    }

    pub(crate) async fn upload_conversation_attachment_impl(
        &self,
        conversation_id: &str,
        plaintext: &[u8],
        mime_type: String,
    ) -> Result<UploadedConversationAttachment, MLSError> {
        if conversation_id.trim().is_empty() {
            return Err(MLSError::invalid_input("conversation_id must not be empty"));
        }
        if plaintext.is_empty() {
            return Err(MLSError::invalid_input(
                "attachment plaintext must not be empty",
            ));
        }
        let canonical_mime = crate::security_policy::validate_media_attachment_mime(&mime_type)
            .map_err(MLSError::invalid_input)?;
        let encrypted = catbird_mls::blob_crypto::encrypt_blob(plaintext)
            .map_err(|e| MLSError::Cryptography(format!("encrypt attachment: {e}")))?;
        let meta = labyrinth::attachment::AttachmentCiphertextMeta::from_ciphertext(
            &encrypted.ciphertext,
            Some(canonical_mime.clone()),
        )
        .map_err(|e| MLSError::invalid_input(format!("attachment metadata: {e}")))?;
        self.pin_wasm_conversation(conversation_id)?;
        let created_at = datetime_from_ms(now_ms().max(0) as u64);
        let (deps, gateway) = self.wasm_archive_deps_with_gateway()?;
        let store = deps.resolving_thread_store().map_err(wasm_archive_error)?;
        let (space_uri, cid, rkey) = store
            .upload_conversation_attachment_blob(
                conversation_id,
                &encrypted.ciphertext,
                &meta,
                &created_at,
            )
            .await
            .map_err(|e| {
                MLSError::Internal(format!("upload conversation Space attachment: {e}"))
            })?;
        let _ = gateway.persist_writer_rev_floors(&store.export_writer_rev_floors());
        let locator = format!("{space_uri}|{}|{cid}", self.account_did);
        Ok(UploadedConversationAttachment {
            locator,
            space_uri,
            repo_did: self.account_did.clone(),
            cid,
            rkey,
            symmetric_key: encrypted.key,
            iv: encrypted.iv,
            ciphertext_sha256: meta.sha256.to_vec(),
            ciphertext_size: meta.ciphertext_size,
            mime_type: canonical_mime,
        })
    }

    pub(crate) async fn download_conversation_attachment_impl(
        &self,
        locator: &str,
        symmetric_key: &[u8],
        iv: &[u8],
        expected_sha256: Option<&[u8]>,
    ) -> Result<Vec<u8>, MLSError> {
        let Some((space_uri, repo_did, cid)) = split_attachment_locator(locator) else {
            return Err(MLSError::invalid_input(
                "attachment locator must be \"{spaceURI}|{repoDID}|{cid}\" or \"{spaceURI}/{repoDID}#{cid}\"",
            ));
        };
        if cid.trim().is_empty() || cid.contains('|') {
            return Err(MLSError::invalid_input("attachment locator CID is invalid"));
        }
        let parsed_space = atproto_spaces::SpaceUri::parse_hedged(space_uri)
            .map_err(|e| MLSError::invalid_input(format!("invalid attachment Space URI: {e}")))?;
        if !atproto_spaces::is_valid_did(repo_did) {
            return Err(MLSError::invalid_input(
                "attachment locator repoDID is invalid",
            ));
        }
        let (_, gateway) = self.wasm_archive_deps_with_gateway()?;
        let space_rpc = SpaceXrpcTransport::new(gateway);
        let ciphertext = space_rpc
            .get_blob(&parsed_space.raw, repo_did, cid)
            .await
            .map_err(|e| MLSError::Cryptography(format!("download Space attachment: {e:?}")))?;
        let actual_sha = Sha256::digest(&ciphertext);
        let expected_sha_hex = if let Some(exp_sha) = expected_sha256.filter(|s| !s.is_empty()) {
            if actual_sha.as_slice() != exp_sha {
                return Err(MLSError::Cryptography(
                    "attachment ciphertext SHA-256 mismatch".into(),
                ));
            }
            hex::encode(exp_sha)
        } else {
            hex::encode(actual_sha)
        };
        catbird_mls::blob_crypto::decrypt_blob(&ciphertext, symmetric_key, iv, &expected_sha_hex)
            .map_err(|e| MLSError::Cryptography(format!("decrypt attachment: {e}")))
    }

    fn extract_own_device_views(resp: &Value) -> Vec<&Value> {
        resp.get("items")
            .and_then(Value::as_array)
            .or_else(|| resp.get("devices").and_then(Value::as_array))
            .map(|arr| {
                arr.iter()
                    .map(|item| item.get("device").unwrap_or(item))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn decode_device_pubkey_field(field: &Value) -> Vec<u8> {
        chat_wire::json_bytes(field)
            .ok()
            .or_else(|| {
                field
                    .get("$bytes")
                    .and_then(Value::as_str)
                    .or_else(|| field.as_str())
                    .and_then(|b64| {
                        STANDARD
                            .decode(b64)
                            .ok()
                            .or_else(|| STANDARD.decode(b64.trim_end_matches('=')).ok())
                    })
            })
            .unwrap_or_default()
    }

    pub(crate) async fn list_devices_impl(&self) -> Result<Vec<RegisteredDeviceInfo>, MLSError> {
        let (session_token, own_device_id) = self.require_live_session()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        // P0 S4: Cross-check home DS device inventory against CARv1-verified PDS
        // `blue.catbird.chat.device` records and local `recognized_own_device:{id}` markers so
        // web surfaces real `pds_only` and `unrecognized` flags identically to native.
        let mut pds_by_device: BTreeMap<String, Vec<u8>> = self
            .fetch_verified_peer_pds_devices_and_revoked(&session_token, &self.account_did)
            .await?
            .0
            .into_iter()
            .collect();
        let ds_resp = match self
            .ds_signed_get(
                &session_token,
                &own_device_id,
                "blue.catbird.chat.getOwnDevices",
                &[("actorDeviceId", &own_device_id), ("limit", "100")],
                &signer,
            )
            .await
        {
            Ok(resp) => Some(resp),
            Err(error) => {
                tracing::warn!(%error, "home DS device inventory unavailable in WASM; showing verified PDS records");
                None
            }
        };
        let mailbox_by_transport: BTreeMap<[u8; 32], String> =
            if self.is_device_pending_approval_impl()? {
                BTreeMap::new()
            } else if let Ok(deps) = self.wasm_archive_deps() {
                match deps.list_mailbox_devices().await {
                    Ok(devs) => devs
                        .into_iter()
                        .filter(|d| !d.r#virtual && d.revoked_at.is_none())
                        .filter_map(|d| {
                            let binding = d.chat_binding().ok().flatten()?;
                            Some((
                                binding.transport_public_key,
                                hex::encode(d.device_key_pubkey.0),
                            ))
                        })
                        .collect(),
                    Err(_) => BTreeMap::new(),
                }
            } else {
                BTreeMap::new()
            };
        let db = self.require_db_mls()?;
        let mut out = Vec::new();
        for item in ds_resp
            .as_ref()
            .map(Self::extract_own_device_views)
            .unwrap_or_default()
        {
            let Some(device_id) = item["deviceId"].as_str().map(str::to_owned) else {
                continue;
            };
            let pubkey_bytes = Self::decode_device_pubkey_field(&item["signaturePublicKey"]);
            let labyrinth_device_key_hex = <[u8; 32]>::try_from(pubkey_bytes.as_slice())
                .ok()
                .and_then(|pk| mailbox_by_transport.get(&pk).cloned());
            let key_id = item["keyId"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| derive_key_id(&pubkey_bytes));
            // Never trust server `isCurrentDevice` to suppress an unrecognized-device alert.
            let is_current = device_id == own_device_id;
            let pds_key = pds_by_device.remove(&device_id);
            let recognized_key = db
                .backend()
                .get_account_meta(&format!("recognized_own_device:{device_id}"))?;
            let status = item["status"].as_str().unwrap_or("unknown").to_owned();
            let unrecognized = if status == "revoked" {
                pds_key.is_some()
            } else {
                pds_key.as_deref() != Some(pubkey_bytes.as_slice())
                    || (is_current && pubkey_bytes.as_slice() != signer.public())
                    || (!is_current
                        && recognized_key.as_deref() != Some(hex::encode(&pubkey_bytes).as_str()))
            };
            out.push(RegisteredDeviceInfo {
                device_id,
                device_name: item["deviceName"].as_str().map(str::to_owned),
                signature_public_key: pubkey_bytes,
                key_id,
                auth_generation: item["authGeneration"].as_i64().unwrap_or(1),
                status,
                created_at: item["createdAt"].as_str().unwrap_or("").to_owned(),
                last_active_at: item["lastActiveAt"].as_str().map(str::to_owned),
                dormant_at: item["dormantAt"].as_str().map(str::to_owned),
                labyrinth_device_key_hex,
                is_current_device: is_current,
                unrecognized,
                // The browser keeps no enrollment snapshot or admission marker.
                predates_this_device: false,
                admitted_this_device: false,
            });
        }
        for (device_id, signature_public_key) in pds_by_device {
            let key_id = derive_key_id(&signature_public_key);
            let is_current_device = device_id == own_device_id;
            let recognized_key = db
                .backend()
                .get_account_meta(&format!("recognized_own_device:{device_id}"))?;
            let unrecognized = if is_current_device {
                signature_public_key.as_slice() != signer.public()
            } else {
                recognized_key.as_deref() != Some(hex::encode(&signature_public_key).as_str())
            };
            out.push(RegisteredDeviceInfo {
                is_current_device,
                device_id,
                device_name: None,
                signature_public_key,
                key_id,
                auth_generation: 0,
                status: if ds_resp.is_some() {
                    "pds_only"
                } else {
                    "ds_unavailable"
                }
                .to_owned(),
                created_at: String::new(),
                last_active_at: None,
                dormant_at: None,
                labyrinth_device_key_hex: None,
                unrecognized: ds_resp.is_some() || unrecognized,
                predates_this_device: false,
                admitted_this_device: false,
            });
        }
        for dev in &out {
            let only_unconfirmed_here = dev.predates_this_device || dev.admitted_this_device;
            if (dev.unrecognized && !only_unconfirmed_here)
                || dev.status == "pds_only"
                || dev.status == "pending_approval"
            {
                self.notify_unrecognized_own_device(&dev.device_id, &dev.status);
            }
        }
        Ok(out)
    }

    fn unfinished_device_removals(&self) -> Result<BTreeMap<String, String>, MLSError> {
        self.require_db_mls()?
            .backend()
            .get_account_meta(UNFINISHED_DEVICE_REMOVALS)?
            .map(|raw| serde_json::from_str(&raw).map_err(|e| MLSError::Internal(e.to_string())))
            .transpose()
            .map(Option::unwrap_or_default)
    }

    /// Whether `epoch` is the backup epoch this device last verified as its own, attested by a
    /// device whose removal is saved but unfinished. Its revocation is public, so the epoch no
    /// longer passes as a peer's would, but it stays this account's epoch until the key change:
    /// the native client archives under it too. Peers' epochs never get this exception.
    fn is_own_epoch_awaiting_removal(&self, epoch: &EpochPublic) -> Result<bool, MLSError> {
        let attester = hex::encode(epoch.attestation.transport_public_key);
        if !self
            .unfinished_device_removals()?
            .values()
            .any(|key| *key == attester)
        {
            return Ok(false);
        }
        Ok(self
            .require_db_mls()?
            .backend()
            .get_account_meta(&chat_wire::partridge_epoch_anchor_key(&self.account_did))?
            .and_then(|raw| chat_wire::decode_partridge_epoch_anchor(&raw))
            .is_some_and(|(seq, head)| seq == epoch.seq && head == epoch.head))
    }

    /// Record the epoch a removal starts from, so archiving can go on under it if the key change
    /// fails (`is_own_epoch_awaiting_removal`).
    async fn record_epoch_before_removal(&self, session: &LabyrinthSession) {
        if let Err(error) = self.save_wasm_archive_status(session, false, false).await {
            tracing::warn!(%error, "could not record the backup epoch before a device removal");
        }
    }

    fn update_unfinished_device_removals(
        &self,
        edit: impl FnOnce(&mut BTreeMap<String, String>),
    ) -> Result<(), MLSError> {
        self.require_db_mls()?.write_tx(|tx| {
            let mut removals: BTreeMap<String, String> = tx
                .get_account_meta(UNFINISHED_DEVICE_REMOVALS)?
                .map(|raw| {
                    serde_json::from_str(&raw).map_err(|e| MLSError::Internal(e.to_string()))
                })
                .transpose()?
                .unwrap_or_default();
            edit(&mut removals);
            if removals.is_empty() {
                return tx.delete_account_meta(UNFINISHED_DEVICE_REMOVALS);
            }
            tx.put_account_meta(
                UNFINISHED_DEVICE_REMOVALS,
                &serde_json::to_string(&removals).map_err(|e| MLSError::Internal(e.to_string()))?,
                now_ms(),
            )
        })
    }

    /// Finish device removals whose backup key change was interrupted or never started. The
    /// caller holds `recovery_changes`. A replacement code is not shown here, so the reminder to
    /// create one stays set; it is written before the key change so that no crash can lose it.
    async fn finish_pending_removals(
        &self,
        session: &mut LabyrinthSession,
    ) -> Result<(), MLSError> {
        let unfinished = self.unfinished_device_removals()?;
        if unfinished.is_empty() && !session.has_pending_removals() {
            return Ok(());
        }
        self.ensure_recovery_share_home_service_pin().await?;
        self.record_epoch_before_removal(session).await;
        let (prior_needs_attention, _) = self.begin_recovery_generation()?;
        let mut reports: Vec<_> = session
            .finish_pending_removals()
            .await
            .map_err(wasm_archive_error)?
            .into_iter()
            .collect();
        for key in unfinished.values() {
            let key = hex::decode(key)
                .ok()
                .and_then(|key| <[u8; 32]>::try_from(key).ok())
                .ok_or_else(|| MLSError::Internal("unfinished device removal key".into()))?;
            // Returns nothing for a device that is already out.
            reports.extend(
                session
                    .revoke_chat_device(key)
                    .await
                    .map_err(wasm_archive_error)?,
            );
        }
        let code_replaced = reports
            .iter()
            .any(|report| report.rekeyed_recovery_code.is_some());
        let passkeys_replaced = reports
            .iter()
            .any(|report| !report.rekeyed_passkeys.is_empty());
        self.save_wasm_archive_status(session, code_replaced, false)
            .await?;
        self.update_unfinished_device_removals(|removals| {
            removals.retain(|device, _| !unfinished.contains_key(device));
        })?;
        let exclusions: Vec<_> = reports
            .into_iter()
            .flat_map(|report| report.exclusions)
            .map(|excluded| LabyrinthRotationExclusion {
                device_key_hex: excluded.device_key.map(hex::encode),
                reason: excluded.reason,
                recovery_method: excluded
                    .recovery_method
                    .map(|method| method.as_str().to_owned()),
            })
            .collect();
        self.require_db_mls()?.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("Labyrinth status not initialized".into()))?;
            let mut status: LabyrinthBackupStatus =
                serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            status.recovery_needs_attention = prior_needs_attention || code_replaced;
            status.has_passkey_prf &= !passkeys_replaced;
            if !exclusions.is_empty() {
                status.rotation_exclusions = exclusions;
            }
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
                now_ms(),
            )
        })
    }

    /// Whether the background upkeep may open the archive now: 30 s after a first failure,
    /// doubling to at most 5 min, and 10 min after a success unless a removal is waiting.
    /// Anything unreadable, and a time ahead of the clock, counts as due.
    fn archive_upkeep_due(&self, removal_waiting: bool) -> Result<bool, MLSError> {
        let last = self
            .require_db_mls()?
            .backend()
            .get_labyrinth_state(ARCHIVE_UPKEEP_STATE)?
            .and_then(|raw| serde_json::from_slice::<(u32, i64)>(&raw).ok());
        let Some((failures, at_ms)) = last else {
            return Ok(true);
        };
        let wait_ms = match failures {
            0 if removal_waiting => 0,
            0 => ARCHIVE_UPKEEP_INTERVAL_MS,
            _ => ARCHIVE_UPKEEP_BACKOFF_BASE_MS
                .saturating_mul(1_i64 << (failures - 1).min(16))
                .min(ARCHIVE_UPKEEP_BACKOFF_MAX_MS),
        };
        Ok(!(0..wait_ms).contains(&now_ms().saturating_sub(at_ms)))
    }

    fn record_archive_upkeep(&self, succeeded: bool) {
        let recorded = self.require_db_mls().and_then(|db| {
            db.write_tx(|tx| {
                let failures = match succeeded {
                    true => 0,
                    false => tx
                        .get_labyrinth_state(ARCHIVE_UPKEEP_STATE)?
                        .and_then(|raw| serde_json::from_slice::<(u32, i64)>(&raw).ok())
                        .map_or(0, |(failures, _)| failures)
                        .saturating_add(1),
                };
                let ts = now_ms();
                tx.put_labyrinth_state(
                    ARCHIVE_UPKEEP_STATE,
                    &serde_json::to_vec(&(failures, ts))
                        .map_err(|e| MLSError::Internal(e.to_string()))?,
                    ts,
                )
            })
        });
        if let Err(error) = recorded {
            tracing::warn!(%error, "could not record the archive upkeep outcome");
        }
    }

    /// Background upkeep of an established archive: finish an interrupted device removal and
    /// delete recovery shares that outlived one. The caller holds `archive_flush`. Fails only
    /// when a removal is still unfinished.
    async fn run_archive_upkeep(&self) -> Result<(), MLSError> {
        if self.live_session().is_none() {
            return Ok(());
        }
        let removal_waiting = !self.unfinished_device_removals()?.is_empty();
        let status = self
            .require_db_mls()?
            .backend()
            .get_labyrinth_state("status_json")?
            .and_then(|raw| serde_json::from_slice::<LabyrinthBackupStatus>(&raw).ok());
        if !status.is_some_and(|status| {
            status.backup_enabled && (status.archive_established || removal_waiting)
        }) || !self.archive_upkeep_due(removal_waiting)?
            || self.is_device_pending_approval_impl()?
        {
            return Ok(());
        }
        // A recovery action in progress finishes the removal itself and shows its code.
        let Some(_recovery) = self.recovery_changes.try_lock() else {
            return Ok(());
        };
        let deps = self.wasm_archive_deps()?;
        let opened = if removal_waiting {
            deps.enable().await.map(Some)
        } else {
            deps.open().await
        };
        let result = match opened {
            Ok(Some(mut session)) => {
                let finished = self.finish_pending_removals(&mut session).await;
                if let Err(error) = session.finish_revoked_recovery_deletions().await {
                    tracing::warn!(%error, "could not delete a replaced recovery share");
                }
                finished
            }
            Ok(None) => Ok(()),
            Err(error) => {
                self.record_archive_upkeep(false);
                if removal_waiting {
                    return Err(wasm_archive_error(error));
                }
                tracing::warn!(%error, "could not open the archive for upkeep");
                return Ok(());
            }
        };
        self.record_archive_upkeep(result.is_ok());
        result
    }

    /// Sync has nothing to upload, so no flush will run the upkeep.
    pub(crate) async fn run_archive_upkeep_on_sync(&self) -> Result<(), MLSError> {
        let _guard = self.archive_flush.lock().await;
        self.run_archive_upkeep().await
    }

    /// Publish the PDS record that makes peers stop trusting `target_device_id`. A record that
    /// already exists counts only if it is a valid revocation signed by one of `verified_pds_keys`.
    async fn publish_pds_device_revocation(
        &self,
        session_token: &str,
        own_device_id: &str,
        target_device_id: &str,
        verified_pds_keys: &BTreeMap<String, Vec<u8>>,
        signer: &SignatureKeyPair,
    ) -> Result<(), MLSError> {
        let body = chat_wire::build_pds_device_revocation_create_record_body_at(
            &self.account_did,
            own_device_id,
            target_device_id,
            &chat_wire::now_rfc3339_millis(),
            signer,
            Some("revoked_by_sibling"),
        )?;
        let (status, _) = self
            .pds_post_json(session_token, "/xrpc/com.atproto.repo.createRecord", body)
            .await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        // A PDS answers a duplicate `createRecord` with 400, 409 or 500.
        if matches!(status, 400 | 409 | 500) {
            let path = format!(
                "/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
                chat_wire::urlencode_form_component(&self.account_did),
                "blue.catbird.chat.deviceRevocation",
                chat_wire::urlencode_form_component(target_device_id),
            );
            let (get_status, _, bytes) = self.pds_get(session_token, &path).await?;
            if get_status == 200 {
                let existing: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                return chat_wire::verify_pds_device_revocation_record(
                    &self.account_did,
                    target_device_id,
                    &existing["value"],
                    verified_pds_keys,
                )
                .map(|_| ());
            }
        }
        Err(MLSError::Internal(format!(
            "createRecord blue.catbird.chat.deviceRevocation HTTP {status}"
        )))
    }

    pub(crate) async fn revoke_device_impl(
        &self,
        target_device_id: &str,
    ) -> Result<DeviceRevocationReport, MLSError> {
        if self.is_device_pending_approval_impl()? {
            return Err(MLSError::PendingDeviceAccess {
                reason: "DevicePendingApproval".into(),
            });
        }
        let target_trimmed = target_device_id.trim();
        if target_trimmed.is_empty() {
            return Err(MLSError::invalid_input(
                "target_device_id must not be empty",
            ));
        }
        let (session_token, own_device_id) = self.require_live_session()?;
        if target_trimmed.eq_ignore_ascii_case(&own_device_id) {
            return Err(MLSError::invalid_input(
                "cannot revoke current device via revokeDevice; use retireCurrentDevice to sign out cleanly",
            ));
        }
        let (actor_signer, actor_auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let own_devices = self
            .ds_signed_get(
                &session_token,
                &own_device_id,
                "blue.catbird.chat.getOwnDevices",
                &[("actorDeviceId", &own_device_id), ("limit", "100")],
                &actor_signer,
            )
            .await?;
        let verified_pds_keys = self
            .fetch_verified_own_pds_device_keys(&session_token)
            .await?;
        // Held to the end: a background flush must not finish this removal and swallow the
        // replacement code that belongs in the report.
        let _recovery = self.recovery_changes.lock().await;
        let (target_auth_gen, candidate_pubkey, already_revoked) =
            match Self::extract_own_device_views(&own_devices)
                .into_iter()
                .find(|d| d["deviceId"].as_str() == Some(target_trimmed))
            {
                Some(entry) => (
                    entry["authGeneration"].as_i64().unwrap_or(1).max(1),
                    Self::decode_device_pubkey_field(&entry["signaturePublicKey"]),
                    entry["status"].as_str() == Some("revoked"),
                ),
                // An earlier attempt revoked the device but did not finish.
                None => self
                    .unfinished_device_removals()?
                    .get(target_trimmed)
                    .map(|key| {
                        hex::decode(key)
                            .map(|decoded| (1, decoded, true))
                            .map_err(|_| {
                                MLSError::Cryptography(format!(
                                    "target device {target_trimmed} has malformed unfinished removal key"
                                ))
                            })
                    })
                    .transpose()?
                    .ok_or_else(|| {
                        MLSError::invalid_input("target_device_id not found in getOwnDevices")
                    })?,
            };
        let target_pubkey: [u8; 32] = verified_pds_keys
            .get(target_trimmed)
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "target device {target_trimmed} missing verified PDS blue.catbird.chat.device record"
                ))
            })
            .and_then(|key| {
                <[u8; 32]>::try_from(key.as_slice()).map_err(|_| {
                    MLSError::Cryptography(format!(
                        "target device {target_trimmed} has malformed PDS signaturePublicKey"
                    ))
                })
            })?;
        if candidate_pubkey.as_slice() != target_pubkey.as_slice() {
            return Err(MLSError::Cryptography(format!(
                "target device {target_trimmed} signaturePublicKey missing or mismatched with verified PDS record"
            )));
        }
        // No server or live-group mutation may start until v3 removal can reach the
        // independently proven home service and the replacement-code reminder is durable.
        self.ensure_recovery_share_home_service_pin().await?;
        let (prior_needs_attention, recovery_generation) = self.begin_recovery_generation()?;

        if !already_revoked {
            let revoke_body = json!({
                "$type": "blue.catbird.chat.defs#deviceRevocationBody",
                "signatureDomain": "CATBIRD-CHAT-DEVICE-REVOKE\0",
                "actorDid": self.account_did,
                "actorDeviceId": own_device_id,
                "authGeneration": actor_auth_gen,
                "targetDeviceId": target_trimmed,
                "targetAuthGeneration": target_auth_gen,
                "idempotencyKey": uuid::Uuid::new_v4().to_string(),
                "keyId": derive_key_id(actor_signer.public()),
                "signedAt": chat_wire::now_rfc3339_millis(),
            });
            let _ = self
                .submit_signed_chat_op(
                    &session_token,
                    &own_device_id,
                    Some(actor_auth_gen),
                    CanonicalOperation::RevokeDevice,
                    &revoke_body,
                    &actor_signer,
                )
                .await?;
        }
        let ds_revoked = true;
        // Saved before anything else can fail, so the background upkeep can finish it.
        self.update_unfinished_device_removals(|removals| {
            removals.insert(target_trimmed.to_owned(), hex::encode(target_pubkey));
        })?;
        let groups_updated = self
            .remove_specific_device_from_active_groups_impl(target_trimmed)
            .await
            .unwrap_or(0);

        // Before the backup key change: that can fail partway, and peers must stop trusting the
        // removed device either way.
        let pds_record_deleted = match self
            .publish_pds_device_revocation(
                &session_token,
                &own_device_id,
                target_trimmed,
                &verified_pds_keys,
                &actor_signer,
            )
            .await
        {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(%error, "could not publish the device revocation record");
                false
            }
        };

        let mut labyrinth_rotated = false;
        let mut new_epoch_seq = None;
        let mut rekeyed_recovery_code = None;
        let mut rekeyed_passkey_ids = Vec::new();
        let mut collected_exclusions = Vec::new();

        let reports = async {
            let mut session = self
                .wasm_archive_deps()?
                .enable()
                .await
                .map_err(wasm_archive_error)?;
            self.record_epoch_before_removal(&session).await;
            let reports = session
                .revoke_chat_device(target_pubkey)
                .await
                .map_err(wasm_archive_error)?;
            if let Err(error) = self
                .save_wasm_archive_status(
                    &session,
                    reports
                        .iter()
                        .any(|report| report.rekeyed_recovery_code.is_some()),
                    false,
                )
                .await
            {
                tracing::warn!(%error, "chat device revocation committed but archive status refresh failed");
            }
            Ok::<_, MLSError>(reports)
        }
        .await
        // Start the retry schedule for the background upkeep.
        .inspect_err(|_| self.record_archive_upkeep(false))?;
        if let Err(error) = self.update_unfinished_device_removals(|removals| {
            removals.remove(target_trimmed);
        }) {
            tracing::warn!(%error, "finished device removal stays queued for a harmless recheck");
        }
        for report in reports {
            labyrinth_rotated = true;
            new_epoch_seq = Some(report.new_epoch);
            if report.rekeyed_recovery_code.is_some() {
                rekeyed_recovery_code = report.rekeyed_recovery_code;
            }
            rekeyed_passkey_ids.extend(
                report
                    .rekeyed_passkeys
                    .into_iter()
                    .map(|credential_id| credential_id.to_vec()),
            );
            collected_exclusions.extend(report.exclusions.into_iter().map(|excluded| {
                LabyrinthRotationExclusion {
                    device_key_hex: excluded.device_key.map(hex::encode),
                    reason: excluded.reason,
                    recovery_method: excluded
                        .recovery_method
                        .map(|method| method.as_str().to_owned()),
                }
            }));
        }

        let status_update = self.persist_revocation_status(RevocationStatusUpdate {
            target_device_id: target_trimmed,
            new_epoch_seq,
            rotation_exclusions: (!collected_exclusions.is_empty()).then_some(collected_exclusions),
            has_rekeyed_passkeys: !rekeyed_passkey_ids.is_empty(),
            prior_needs_attention,
            has_rekeyed_recovery_code: rekeyed_recovery_code.is_some(),
            recovery_generation,
        });
        if let Err(error) = status_update {
            tracing::warn!(%error, "chat device revocation committed but UI status update failed");
        }

        Ok(DeviceRevocationReport {
            recovery_generation,
            target_device_id: target_trimmed.to_owned(),
            ds_revoked,
            groups_updated,
            labyrinth_rotated,
            new_epoch_seq,
            pds_record_deleted,
            rekeyed_recovery_code,
            rekeyed_passkey_ids,
        })
    }
    pub(crate) async fn revoke_labyrinth_device_impl(
        &self,
        target_device_id: &str,
    ) -> Result<LabyrinthRevocationOutcome, MLSError> {
        if self.is_device_pending_approval_impl()? {
            return Err(MLSError::PendingDeviceAccess {
                reason: "DevicePendingApproval".into(),
            });
        }
        let target = hex::decode(target_device_id.trim())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| {
                MLSError::invalid_input("target_device_id must be a 32-byte Labyrinth device key")
            })?;
        let raw = self
            .require_db_mls()?
            .backend()
            .get_labyrinth_state("status_json")?
            .ok_or_else(|| MLSError::InvalidState("Labyrinth status not initialized".into()))?;
        let prior_status: LabyrinthBackupStatus =
            serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
        let _recovery = self.recovery_changes.lock().await;
        self.ensure_recovery_share_home_service_pin().await?;
        let (prior_needs_attention, recovery_generation) = self.begin_recovery_generation()?;

        let mut session = self
            .wasm_archive_deps()?
            .enable()
            .await
            .map_err(wasm_archive_error)?;
        let report = session
            .revoke_device(target)
            .await
            .map_err(wasm_archive_error)
            // The session saved the removal as pending; start its retry schedule.
            .inspect_err(|_| self.record_archive_upkeep(false))?;
        if let Err(error) = self
            .save_wasm_archive_status(&session, report.rekeyed_recovery_code.is_some(), false)
            .await
        {
            tracing::warn!(%error, "archive revocation committed but status refresh failed");
        }

        let new_epoch = report.new_epoch;
        let rekeyed_recovery_code = report.rekeyed_recovery_code;
        let rekeyed_passkey_ids: Vec<Vec<u8>> = report
            .rekeyed_passkeys
            .into_iter()
            .map(|credential_id| credential_id.to_vec())
            .collect();
        let exclusions: Vec<LabyrinthRotationExclusion> = report
            .exclusions
            .into_iter()
            .map(|excluded| LabyrinthRotationExclusion {
                device_key_hex: excluded.device_key.map(hex::encode),
                reason: excluded.reason,
                recovery_method: excluded
                    .recovery_method
                    .map(|method| method.as_str().to_owned()),
            })
            .collect();
        let mut fallback_status = prior_status;
        fallback_status.epoch_seq = new_epoch;
        fallback_status.rotation_exclusions = exclusions.clone();
        fallback_status.recovery_needs_attention =
            prior_needs_attention || rekeyed_recovery_code.is_some();
        fallback_status.recovery_generation = recovery_generation;
        fallback_status.has_recovery_code |= rekeyed_recovery_code.is_some();
        if !rekeyed_passkey_ids.is_empty() {
            fallback_status.has_passkey_prf = false;
        }

        let status = self.persist_revocation_status(RevocationStatusUpdate {
            target_device_id,
            new_epoch_seq: Some(new_epoch),
            rotation_exclusions: Some(exclusions),
            has_rekeyed_passkeys: !rekeyed_passkey_ids.is_empty(),
            prior_needs_attention,
            has_rekeyed_recovery_code: rekeyed_recovery_code.is_some(),
            recovery_generation,
        });
        let status = match status {
            Ok(status) => status,
            Err(error) => {
                tracing::warn!(%error, "archive revocation committed but UI status update failed");
                fallback_status
            }
        };
        Ok(LabyrinthRevocationOutcome {
            status,
            rekeyed_recovery_code,
            rekeyed_passkey_ids,
        })
    }

    fn persist_revocation_status(
        &self,
        update: RevocationStatusUpdate<'_>,
    ) -> Result<LabyrinthBackupStatus, MLSError> {
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            let raw = tx
                .get_labyrinth_state("status_json")?
                .ok_or_else(|| MLSError::InvalidState("Labyrinth status not initialized".into()))?;
            let mut status: LabyrinthBackupStatus =
                serde_json::from_slice(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            status
                .active_device_ids
                .retain(|id| id != update.target_device_id);
            if let Some(seq) = update.new_epoch_seq {
                status.epoch_seq = seq;
            }
            if let Some(exclusions) = update.rotation_exclusions {
                status.rotation_exclusions = exclusions;
            }
            if update.has_rekeyed_passkeys {
                status.has_passkey_prf = false;
            }
            status.recovery_needs_attention =
                update.prior_needs_attention || update.has_rekeyed_recovery_code;
            status.recovery_generation = status.recovery_generation.max(update.recovery_generation);
            if update.has_rekeyed_recovery_code {
                status.has_recovery_code = true;
            }
            tx.upsert_mutation_journal(&MutationJournalRow {
                journal_id: format!("revoke-{}-{}", update.target_device_id, status.epoch_seq),
                op_type: "device_revocation".to_string(),
                epoch_seq: status.epoch_seq,
                state_json: json!({ "revokedDeviceId": update.target_device_id }).to_string(),
                status: "completed".to_string(),
                created_at_ms: ts,
                updated_at_ms: ts,
            })?;
            tx.put_labyrinth_state(
                "status_json",
                &serde_json::to_vec(&status).map_err(|e| MLSError::Internal(e.to_string()))?,
                ts,
            )?;
            Ok(status)
        })
    }

    pub(crate) async fn retire_current_device_pre_wipe(&self) -> Result<(), MLSError> {
        let _ = self.require_db_mls()?;
        let _ = self.flush_labyrinth_queue_impl(None).await;
        if let Some((session_token, own_device_id)) = self.live_session() {
            if let Ok((signer, _)) = self.load_enrolled_signer_and_auth_gen() {
                let other_active = self
                    .ds_signed_get(
                        &session_token,
                        &own_device_id,
                        "blue.catbird.chat.getOwnDevices",
                        &[("actorDeviceId", &own_device_id), ("limit", "100")],
                        &signer,
                    )
                    .await
                    .ok()
                    .map(|resp| {
                        Self::extract_own_device_views(&resp).into_iter().any(|d| {
                            d["deviceId"].as_str() != Some(own_device_id.as_str())
                                && matches!(d["status"].as_str(), Some("active"))
                        })
                    })
                    .unwrap_or(false);
                if !other_active {
                    if let Ok(db) = self.require_db_mls() {
                        if let Ok(convs) = db.backend().all_conversation_ids() {
                            for conv in convs {
                                let _ = self.leave_conversation_impl(&conv).await;
                            }
                        }
                    }
                    let created_at = chat_wire::now_rfc3339_millis();
                    if let Ok(bytes) = chat_wire::build_pds_device_revocation_create_record_body_at(
                        &self.account_did,
                        &own_device_id,
                        &own_device_id,
                        &created_at,
                        &signer,
                        Some("retired"),
                    ) {
                        let _ = self
                            .pds_post_json(
                                &session_token,
                                "/xrpc/com.atproto.repo.createRecord",
                                bytes,
                            )
                            .await;
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn delete_account_data_remote_impl(&self) -> Result<(), MLSError> {
        #[derive(serde::Serialize, serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct DeleteAccountRetryState {
            operation_id: String,
            #[serde(alias = "signedAtMs")]
            created_at_ms: i64,
        }
        const RETRY_META_KEY: &str = "delete_account_retry_state";

        if self.is_device_pending_approval_impl()? {
            return Err(MLSError::PendingDeviceAccess {
                reason: "DevicePendingApproval".into(),
            });
        }
        let db = self.require_db_mls()?;
        let deps = self.wasm_archive_deps()?;
        let (session_token, own_device_id) = self.require_live_session()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let signer_pk: [u8; 32] = signer
            .public()
            .try_into()
            .map_err(|_| MLSError::Cryptography("archive chat key is not Ed25519".into()))?;

        let existing_retry = db
            .backend()
            .get_account_meta(RETRY_META_KEY)?
            .and_then(|raw| serde_json::from_str::<DeleteAccountRetryState>(&raw).ok())
            .and_then(|state| {
                let op_vec = hex::decode(&state.operation_id).ok()?;
                let op_id: [u8; 16] = op_vec.try_into().ok()?;
                let _ = chrono::DateTime::from_timestamp_millis(state.created_at_ms)?;
                Some((op_id, state.operation_id, state.created_at_ms))
            });
        let (operation_id, op_hex, created_at_ms) = match existing_retry {
            Some(loaded) => loaded,
            None => {
                // Probe PDS for an existing deviceRevocation record (e.g. sibling revocation)
                // before persisting local retry state so `RETRY_META_KEY` is never poisoned.
                let probe_path = format!(
                    "/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
                    chat_wire::urlencode_form_component(&self.account_did),
                    chat_wire::urlencode_form_component(
                        deletion_authority::DEVICE_REVOCATION_COLLECTION,
                    ),
                    chat_wire::urlencode_form_component(&own_device_id),
                );
                if let Ok((200, _, bytes)) = self.pds_get(&session_token, &probe_path).await {
                    if serde_json::from_slice::<Value>(&bytes)
                        .ok()
                        .and_then(|v| v.get("value").cloned())
                        .is_some()
                    {
                        return Err(MLSError::InvalidState(format!(
                            "EnrollmentPdsRecordConflict:{}/{own_device_id}",
                            deletion_authority::DEVICE_REVOCATION_COLLECTION
                        )));
                    }
                }
                let op_id: [u8; 16] = crate::wasm_util::random_array()?;
                let created_at_ms = now_ms().max(0);
                let _ =
                    chrono::DateTime::from_timestamp_millis(created_at_ms).ok_or_else(|| {
                        MLSError::Cryptography("invalid archive deletion clock".into())
                    })?;
                let op_hex = hex::encode(op_id);
                let serialized = serde_json::to_string(&DeleteAccountRetryState {
                    operation_id: op_hex.clone(),
                    created_at_ms,
                })
                .map_err(|e| {
                    MLSError::Internal(format!("serialize delete_account_retry_state: {e}"))
                })?;
                db.write_tx(|tx| tx.put_account_meta(RETRY_META_KEY, &serialized, now_ms()))?;
                (op_id, op_hex, created_at_ms)
            }
        };

        let current_ms = now_ms().max(created_at_ms);
        let write_signed_at_ms = if current_ms.saturating_sub(created_at_ms) > 120_000 {
            current_ms
        } else {
            created_at_ms
        };
        let created_at =
            chrono::DateTime::from_timestamp_millis(created_at_ms).ok_or_else(|| {
                MLSError::Cryptography("invalid archive deletion creation clock".into())
            })?;
        let write_signed_at = chrono::DateTime::from_timestamp_millis(write_signed_at_ms)
            .ok_or_else(|| MLSError::Cryptography("invalid archive deletion clock".into()))?;

        let deletion_session = crate::wasm_client_sync::SyncSessionContext {
            session_token: &session_token,
            canonical_dev_id: &own_device_id,
            signer: &signer,
            auth_gen: 0,
        };
        if let Err(error) = self
            .publish_self_deletion_revocation_wasm(
                &deletion_session,
                &op_hex,
                created_at,
                write_signed_at,
                &signer_pk,
            )
            .await
        {
            if matches!(
                &error,
                MLSError::InvalidState(code)
                    if code.starts_with("EnrollmentPdsRecordConflict:")
            ) {
                let _ = db.write_tx(|tx| tx.delete_account_meta(RETRY_META_KEY));
            }
            return Err(error);
        }

        let doc_bytes = self
            .resolve_did_document(&session_token, &self.account_did)
            .await?
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "DID document not found for own account `{}`",
                    self.account_did
                ))
            })?;
        let pds_endpoint =
            chat_wire::extract_pds_endpoint_from_did_doc(&doc_bytes, &self.account_did)
                .ok_or_else(|| {
                    MLSError::Cryptography(format!(
                        "no #atproto_pds service in DID document for `{}`",
                        self.account_did
                    ))
                })?;
        let key_proof = self
            .fetch_pds_record_car_wasm(
                &pds_endpoint,
                &self.account_did,
                deletion_authority::DEVICE_RECORD_COLLECTION,
                &own_device_id,
                deletion_authority::MAX_REVOCATION_PROOF_BYTES,
            )
            .await?;
        let proved_key = deletion_authority::device_key_from_key_proof(
            &key_proof,
            &self.account_did,
            &own_device_id,
            write_signed_at_ms,
            &doc_bytes,
        );
        if proved_key.as_deref() != Some(signer_pk.as_slice()) {
            return Err(MLSError::insufficient_permissions(format!(
                "own blue.catbird.chat.device/{own_device_id} CARv1 proof failed local verification"
            )));
        }
        let revocation_proof = self
            .fetch_pds_record_car_wasm(
                &pds_endpoint,
                &self.account_did,
                deletion_authority::DEVICE_REVOCATION_COLLECTION,
                &own_device_id,
                deletion_authority::MAX_REVOCATION_PROOF_BYTES,
            )
            .await?;
        if let Err(reason) = deletion_authority::verify_self_deletion_revocation_car_at(
            &revocation_proof,
            &self.account_did,
            &own_device_id,
            &op_hex,
            write_signed_at,
            &signer_pk,
            &doc_bytes,
        ) {
            return Err(MLSError::insufficient_permissions(format!(
                "own blue.catbird.chat.deviceRevocation/{own_device_id} CARv1 proof failed local verification: {reason:?}"
            )));
        }
        let prepared = PreparedAccountDeletion {
            operation_id,
            signed_at: write_signed_at,
            key_proof,
            revocation_proof,
        };
        deps.delete_account_remote_prepared(&prepared)
            .await
            .map_err(|e| MLSError::Internal(format!("delete remote account data: {e}")))?;
        self.invalidate_archive_gateway();
        Ok(())
    }

    pub(crate) async fn get_read_state_impl(
        &self,
        conversation_id: &str,
    ) -> Result<Option<MailboxReadStateRecord>, MLSError> {
        let mut handle = self.acquire_reusable_mailbox_session().await?;
        let res = handle
            .session()
            .get_read_state(conversation_id)
            .await
            .map_err(wasm_archive_error);
        let state = handle.finish(res)?;
        Ok(state.map(|s| MailboxReadStateRecord {
            conversation_id: s.conversation_id,
            read_through_seq: s.read_through_seq,
            updated_at: s.updated_at,
        }))
    }

    pub(crate) async fn advance_read_state_impl(
        &self,
        conversation_id: &str,
        candidate_seq: u64,
    ) -> Result<MailboxReadStateRecord, MLSError> {
        if let Some(cached) = self.last_read_states.borrow().get(conversation_id) {
            if candidate_seq <= cached.read_through_seq {
                return Ok(cached.clone());
            }
        }
        let mut handle = self.acquire_reusable_mailbox_session().await?;
        let res = handle
            .session()
            .advance_read_state(conversation_id, candidate_seq)
            .await
            .map_err(wasm_archive_error);
        let s = handle.finish(res)?;
        let out = MailboxReadStateRecord {
            conversation_id: s.conversation_id,
            read_through_seq: s.read_through_seq,
            updated_at: s.updated_at,
        };
        self.last_read_states
            .borrow_mut()
            .insert(conversation_id.to_owned(), out.clone());
        Ok(out)
    }

    pub(crate) async fn list_read_states_impl(
        &self,
    ) -> Result<Vec<MailboxReadStateRecord>, MLSError> {
        let mut handle = self.acquire_reusable_mailbox_session().await?;
        let res = handle
            .session()
            .list_read_states()
            .await
            .map_err(wasm_archive_error);
        let list = handle.finish(res)?;
        let records: Vec<MailboxReadStateRecord> = list
            .into_iter()
            .map(|s| MailboxReadStateRecord {
                conversation_id: s.conversation_id,
                read_through_seq: s.read_through_seq,
                updated_at: s.updated_at,
            })
            .collect();
        {
            let mut cache = self.last_read_states.borrow_mut();
            for rec in &records {
                cache.insert(rec.conversation_id.clone(), rec.clone());
            }
        }
        Ok(records)
    }

    /// Persist an admin `inviteSecret` record in `OwnerMailbox` (`blue.catbird.partridge.inviteLinkSecret`, `Spec §5.3`).
    pub(crate) async fn put_owner_mailbox_invite_link_secret_impl(
        &self,
        record: &catbird_mls::client::invite_link::AdminInviteLinkSecretRecord,
    ) -> Result<(), MLSError> {
        let updated_at = chat_wire::now_rfc3339_millis();
        let mut handle = self.acquire_reusable_mailbox_session().await?;
        let res = handle
            .session()
            .put_invite_link_secret(record, &updated_at)
            .await
            .map_err(wasm_archive_error);
        handle.finish(res)
    }

    /// List all admin `inviteSecret` records from `OwnerMailbox` (`blue.catbird.partridge.inviteLinkSecret`).
    pub(crate) async fn list_owner_mailbox_invite_link_secrets_impl(
        &self,
    ) -> Result<Vec<catbird_mls::client::invite_link::AdminInviteLinkSecretRecord>, MLSError> {
        let mut handle = self.acquire_reusable_mailbox_session().await?;
        let res = handle
            .session()
            .list_invite_link_secrets()
            .await
            .map_err(wasm_archive_error);
        handle.finish(res)
    }

    /// Delete an admin `inviteSecret` record from `OwnerMailbox` (`blue.catbird.partridge.inviteLinkSecret`).
    pub(crate) async fn delete_owner_mailbox_invite_link_secret_impl(
        &self,
        invite_link_id: &str,
    ) -> Result<(), MLSError> {
        let mut handle = self.acquire_reusable_mailbox_session().await?;
        let res = handle
            .session()
            .delete_invite_link_secret(invite_link_id)
            .await
            .map_err(wasm_archive_error);
        handle.finish(res)
    }

    pub(crate) async fn flush_labyrinth_queue_impl(
        &self,
        conversation_id: Option<&str>,
    ) -> Result<u32, MLSError> {
        let guard = self.archive_flush.lock().await;
        let Some((session_token, device_id)) = self.live_session() else {
            return Ok(0);
        };
        let db = self.require_db_mls()?;
        if let Some(raw) = db.backend().get_labyrinth_state("status_json")? {
            if let Ok(st) = serde_json::from_slice::<LabyrinthBackupStatus>(&raw) {
                if !st.backup_enabled {
                    return Ok(0);
                }
            }
        }
        // Finish an interrupted removal before writing more on unscoped flushes,
        // without opening the full archive session on scoped capacity-overflow flushes.
        let mut first_error = if conversation_id.is_none() {
            let err = self.run_archive_upkeep().await.err();
            if let Some(error) = &err {
                tracing::warn!(%error, "could not finish an interrupted device removal");
            }
            err
        } else {
            None
        };
        // Page `labyrinth_queue` per conversation (`LIMIT 100` in `seq ASC` order) instead of
        // loading `usize::MAX` rows into WASM memory at once (`acf_a07ca74f`, `acf_bb2c3500`).
        let raw_queued_convos = match conversation_id {
            Some(cid) => vec![cid.to_owned()],
            None => db.backend().list_labyrinth_queue_conversations()?,
        };
        if raw_queued_convos.is_empty() {
            return first_error.map_or(Ok(0), Err);
        }
        // Wave 3 Partridge v2: route `channel` conversations exclusively through
        // `flush_channel_archive_v2_impl` (per-era owner shards + Archive Indexer, ZERO MEKs!).
        let mut channel_flushed_total = 0u32;
        let mut queued_convos = Vec::with_capacity(raw_queued_convos.len());
        for cid in raw_queued_convos {
            let is_channel = db
                .backend()
                .get_account_meta(&crate::security_policy::conversation_kind_key(&cid))?
                .is_some_and(|k| k == "channel");
            if is_channel {
                match self.flush_channel_archive_v2_impl(&cid).await {
                    Ok(report) => {
                        channel_flushed_total =
                            channel_flushed_total.saturating_add(report.items_archived);
                    }
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            } else {
                queued_convos.push(cid);
            }
        }
        if queued_convos.is_empty() {
            if let Some(err) = first_error {
                if channel_flushed_total == 0 {
                    return Err(err);
                }
            }
            return Ok(channel_flushed_total);
        }
        let (keys, _) = self.load_enrolled_signer_and_auth_gen()?;
        let public: [u8; 32] = keys
            .public()
            .try_into()
            .map_err(|_| MLSError::Cryptography("archive chat key is not Ed25519".into()))?;
        let signer = Arc::new(WebArchiveSigner { keys, public });
        let gateway = Arc::new(WebArchiveGateway {
            client: self.http_view(),
            db: WasmAccountDb::new(db.backend().clone()),
            session_token: session_token.clone(),
            device_id: device_id.clone(),
            signer: signer.clone(),
            verified_inventories: RefCell::new(BTreeMap::new()),
        });
        let repos: Arc<dyn PublicRepoBackend> = gateway.clone();
        let directory = CompositeDirectory::new(
            Box::new(PdsDirectory::new(repos)),
            Box::new(DsDirectoryStore::new(
                Arc::new(GatewayXrpcTransport::new(
                    gateway.clone(),
                    signer.clone(),
                    self.account_did.clone(),
                    device_id.clone(),
                )),
                None,
            )),
        );

        let page_limit = crate::security_policy::LABYRINTH_FLUSH_PAGE_LIMIT;
        let mut groups: BTreeMap<_, Vec<(String, QueuedLabyrinthArchivePayload)>> = BTreeMap::new();
        let mut selected: Vec<(String, QueuedLabyrinthArchivePayload)> = Vec::new();
        let mut flushed_convos: BTreeSet<String> = BTreeSet::new();
        for cid in queued_convos {
            if selected.len() >= page_limit {
                break;
            }
            loop {
                let rows = db.backend().list_labyrinth_queue(Some(&cid), page_limit)?;
                if rows.is_empty() {
                    break;
                }
                let page_row_count = rows.len();
                let mut decoded = Vec::with_capacity(page_row_count);
                let mut corrupt_in_convo = false;
                for row in rows {
                    match serde_json::from_slice::<QueuedLabyrinthArchivePayload>(
                        &row.payload_bytes,
                    ) {
                        Ok(payload) if payload.conversation_id == row.conversation_id => {
                            decoded.push((row.item_id, payload));
                        }
                        _ => {
                            first_error.get_or_insert(MLSError::Internal(format!(
                                "undecodable Labyrinth archive queue row {}",
                                row.item_id
                            )));
                            corrupt_in_convo = true;
                            break;
                        }
                    }
                }
                // A malformed row could be an earlier opt-out in `cid`: never publish later frames
                // in this conversation until every queued policy frame in `cid` decodes cleanly.
                if corrupt_in_convo {
                    break;
                }
                let remaining_budget = page_limit.saturating_sub(selected.len());
                let decoded: Vec<(
                    String,
                    QueuedLabyrinthArchivePayload,
                    wasm_archive_policy::ParsedArchiveFrame,
                )> = decoded
                    .into_iter()
                    .map(|(item_id, payload)| {
                        let parsed = wasm_archive_policy::ParsedArchiveFrame::parse(
                            &payload.labyrinth_frame_json,
                        );
                        (item_id, payload, parsed)
                    })
                    .collect();
                let needs_policy_write =
                    decoded.iter().any(|(_, _, frame)| frame.tightens_policy());
                let (page_selected, pruned_any): (
                    Vec<(String, QueuedLabyrinthArchivePayload)>,
                    bool,
                ) = if !needs_policy_write {
                    let backend = db.backend();
                    let mut candidates = Vec::with_capacity(decoded.len().min(remaining_budget));
                    let mut to_dequeue = Vec::new();
                    for (item_id, payload, frame) in decoded {
                        if wasm_archive_policy::should_enqueue_parsed(backend, &payload, &frame)? {
                            if candidates.len() < remaining_budget {
                                candidates.push((item_id, payload));
                            }
                        } else {
                            to_dequeue.push(item_id);
                        }
                    }
                    let pruned_any = !to_dequeue.is_empty();
                    if pruned_any {
                        db.write_tx(|tx| {
                            for item_id in &to_dequeue {
                                tx.dequeue_labyrinth_item(item_id)?;
                            }
                            Ok(())
                        })?;
                    }
                    (candidates, pruned_any)
                } else {
                    db.write_tx(|tx| {
                        for (_, payload, frame) in &decoded {
                            wasm_archive_policy::observe_frame_tighten_only_parsed(
                                tx, payload, frame,
                            )?;
                        }
                        let mut allowed_items =
                            Vec::with_capacity(decoded.len().min(remaining_budget));
                        let mut pruned_any = false;
                        for (item_id, payload, frame) in decoded {
                            if wasm_archive_policy::should_enqueue_parsed(tx, &payload, &frame)? {
                                if allowed_items.len() < remaining_budget {
                                    allowed_items.push((item_id, payload));
                                }
                            } else {
                                tx.dequeue_labyrinth_item(&item_id)?;
                                pruned_any = true;
                            }
                        }
                        Ok((allowed_items, pruned_any))
                    })?
                };
                if pruned_any {
                    flushed_convos.insert(cid.clone());
                }
                let all_pruned_full_page = page_selected.is_empty() && page_row_count == page_limit;
                selected.extend(page_selected);
                if !all_pruned_full_page || selected.len() >= page_limit {
                    break;
                }
            }
        }
        let mut flushed = 0u32;
        if !selected.is_empty() {
            for (item_id, payload) in selected {
                let space = payload.space_uri.clone().unwrap_or_else(|| {
                    SpaceRef::conversation(
                        &payload.sequencer_did,
                        &format!("{}-0", payload.conversation_id),
                    )
                    .to_string()
                });
                let key = (
                    payload.conversation_id.clone(),
                    space,
                    payload.group_id_hex.clone(),
                    payload.epoch,
                    payload.expected_member_dids.clone(),
                );
                groups.entry(key).or_default().push((item_id, payload));
            }
            let mut verified_peer_cache: BTreeMap<
                String,
                (Option<EpochPublic>, Vec<(String, Vec<u8>)>),
            > = BTreeMap::new();
            for ((cid, space, ..), items) in groups {
                let archive_ctx = ArchiveGroupContext {
                    session_token: &session_token,
                    gateway: &gateway,
                    directory: &directory,
                    signer: &signer,
                    space: &space,
                };
                match self
                    .archive_group(&archive_ctx, &items, &mut verified_peer_cache)
                    .await
                {
                    Ok((count, dequeued_any)) => {
                        flushed += count;
                        if count > 0 || dequeued_any {
                            flushed_convos.insert(cid);
                        }
                    }
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
            }
        }
        // Release `archive_flush` before acquiring per-room sync locks and sending deferred ACKs.
        drop(guard);
        if !flushed_convos.is_empty() {
            let device = &device_id;
            stream::iter(flushed_convos)
                .map(|cid| async move {
                    let _room_guard = self.room_sync.acquire(&cid).await;
                    let Ok(Some(room)) = self
                        .require_db_mls()
                        .and_then(|d| d.backend().get_conversation(&cid))
                    else {
                        return;
                    };
                    if self.is_conversation_closed(&cid).unwrap_or(true) {
                        return;
                    }
                    let is_active_leaf = self
                        .cached_epoch_roster(&room.group_id, room.epoch)
                        .map(|roster| {
                            roster
                                .leaves
                                .iter()
                                .any(|(did, leaf)| did == &self.account_did && leaf == device)
                        })
                        .unwrap_or(false);
                    if !is_active_leaf {
                        return;
                    }
                    if let Err(error) = self
                        .acknowledge_entries_up_to_impl(&cid, room.last_seq)
                        .await
                    {
                        tracing::warn!(
                            conversation_id = %cid,
                            %error,
                            "post-flush acknowledgeEntries deferred"
                        );
                    }
                })
                .buffer_unordered(MAX_CONCURRENT_POST_FLUSH_ACKS)
                .collect::<Vec<()>>()
                .await;
        }
        first_error.map_or(Ok(flushed), Err)
    }

    async fn archive_group(
        &self,
        ctx: &ArchiveGroupContext<'_>,
        items: &[(String, QueuedLabyrinthArchivePayload)],
        verified_peer_cache: &mut BTreeMap<String, (Option<EpochPublic>, Vec<(String, Vec<u8>)>)>,
    ) -> Result<(u32, bool), MLSError> {
        let ArchiveGroupContext {
            session_token,
            gateway,
            directory,
            signer,
            space,
        } = *ctx;
        let first = &items[0].1;
        let cid = first.conversation_id.as_str();
        if !first.expected_member_dids.contains(&first.sender_did) {
            return Err(MLSError::Cryptography(
                "archive missing authenticated send-time roster".into(),
            ));
        }
        let db = self.require_db_mls()?;
        let lab =
            |error: labyrinth::Error| MLSError::Cryptography(format!("Labyrinth archive: {error}"));

        let mut active_member_dids: Vec<&str> =
            Vec::with_capacity(first.expected_member_dids.len());
        let mut uncached_dids: Vec<String> = Vec::new();
        let mut uncached_seen: BTreeSet<String> = BTreeSet::new();
        for did in &first.expected_member_dids {
            let deletion = chat_wire::account_deletion_key(cid, did);
            if db.backend().get_labyrinth_state(&deletion)?.is_some() {
                continue;
            }
            active_member_dids.push(did.as_str());
            if !verified_peer_cache.contains_key(did) && uncached_seen.insert(did.clone()) {
                uncached_dids.push(did.clone());
            }
        }

        if !uncached_dids.is_empty() {
            let resolved_uncached: Vec<(
                String,
                Result<(Option<EpochPublic>, Vec<(String, Vec<u8>)>), MLSError>,
            )> = stream::iter(uncached_dids)
                .map(|did| async move {
                    let res = async {
                        let epoch_opt = directory.latest(&did).await.map_err(lab)?;
                        let devices = if epoch_opt.is_some() {
                            self.verify_peer_device_keys_via_pds(session_token, &did)
                                .await?
                        } else {
                            Vec::new()
                        };
                        Ok((epoch_opt, devices))
                    }
                    .await;
                    (did, res)
                })
                .buffer_unordered(MAX_CONCURRENT_PEER_RESOLUTIONS)
                .collect()
                .await;
            for (did, res) in resolved_uncached {
                verified_peer_cache.insert(did, res?);
            }
        }

        let mut recipients: Vec<(String, EpochPublic)> = Vec::new();
        for did in active_member_dids {
            let (epoch_opt, devices) = verified_peer_cache
                .get(did)
                .ok_or_else(|| MLSError::Internal(format!("missing resolved peer {did}")))?;
            let Some(epoch) = epoch_opt else {
                tracing::warn!(
                    conversation_id = cid,
                    did = %did,
                    "labyrinth: member never enrolled; excluded from the archive MEK"
                );
                continue;
            };
            if !devices
                .iter()
                .any(|(_, key)| *key == epoch.attestation.transport_public_key)
                && !(did == self.account_did && self.is_own_epoch_awaiting_removal(epoch)?)
            {
                return Err(MLSError::Cryptography(format!(
                    "[CB-18] epoch of {did} is not attested by one of its chat devices"
                )));
            }
            recipients.push((did.to_owned(), epoch.clone()));
        }
        if recipients.is_empty() {
            return Err(MLSError::Cryptography(
                "archive roster has no Labyrinth-enrolled member to read it".into(),
            ));
        }

        for (did, epoch) in &recipients {
            self.check_mailbox_floor(did, epoch, None).map_err(lab)?;
        }
        let heads: Vec<[u8; 32]> = recipients.iter().map(|(_, epoch)| epoch.head).collect();
        let mek_key = format!("web.transport_mek:{cid}");
        let stored = db
            .backend()
            .get_labyrinth_state(&mek_key)?
            .and_then(|raw| stored_transport_mek(&raw, space, signer.public))
            .filter(|mek| mek.reusable_for(&self.account_did, &heads));
        let mek = match stored {
            Some(mek) => mek,
            None => {
                let mut mek = Mek::generate(&heads).map_err(lab)?;
                let fault = SignerFault::default();
                let record = labyrinth::mek::distribute_transport(
                    cid,
                    &mut mek,
                    &LatchedTransportSigner::new(signer.clone(), fault.clone()),
                    &recipients,
                )
                .map_err(lab)?;
                if let Some(error) = fault.take() {
                    return Err(MLSError::Cryptography(format!(
                        "sign MEK distribution: {error}"
                    )));
                }
                let wire = MekDistribution::from_record(
                    &record,
                    None,
                    datetime_from_ms(now_ms().max(0) as u64),
                )
                .map_err(lab)?;
                let body = serde_json::to_vec(&json!({
                    "space": space,
                    "repo": self.account_did,
                    "validate": false,
                    "writes": [{
                        "$type": "com.atproto.space.applyWrites#create",
                        "collection": nsid::MEK,
                        "rkey": wire.rkey(),
                        "value": wire,
                    }],
                }))
                .map_err(|e| MLSError::Internal(format!("serialize MEK applyWrites: {e}")))?;
                let (status, response) = self
                    .pds_post_json(session_token, APPLY_WRITES, body)
                    .await?;
                if !(200..300).contains(&status) {
                    return Err(MLSError::Internal(format!(
                        "MEK applyWrites returned HTTP {status}: {}",
                        String::from_utf8_lossy(&response)
                    )));
                }
                let kept = [
                    mek.secret().as_slice(),
                    mek.roster_hash().as_slice(),
                    space.as_bytes(),
                ]
                .concat();
                db.write_tx(|tx| tx.put_labyrinth_state(&mek_key, &kept, now_ms()))?;
                mek
            }
        };

        #[derive(serde::Deserialize)]
        struct ApplyWriteRkey {
            #[serde(default)]
            rkey: Option<String>,
        }

        let mut prepared_writes: Vec<(
            &str,
            &QueuedLabyrinthArchivePayload,
            Vec<u8>,
            std::ops::Range<usize>,
        )> = Vec::with_capacity(items.len());
        let mut covered_item_ids: Vec<&str> = Vec::new();
        for (item_id, payload) in items {
            // A concurrent sync may have erased this item while recipient keys were fetched.
            if db.backend().archive_frame_covered(payload)? {
                covered_item_ids.push(item_id.as_str());
                continue;
            }
            let (batch_space, body) = chat_wire::build_space_apply_writes_for_queue_payload(
                payload,
                &mek,
                &signer.keys,
                &self.account_did,
            )?;
            if batch_space != space {
                return Err(MLSError::Internal(
                    "archive batch Space differs from its MEK's Space".into(),
                ));
            }
            let write_range = {
                let body_str = std::str::from_utf8(&body)
                    .map_err(|e| MLSError::Internal(format!("parse applyWrites body: {e}")))?;
                let writes_raw =
                    crate::security_policy::extract_top_level_json_field_raw(body_str, "writes")
                        .map_err(|e| MLSError::Internal(format!("parse applyWrites body: {e}")))?;
                let write_item_raw =
                    crate::security_policy::extract_first_json_array_element_raw(writes_raw)
                        .map_err(|_| MLSError::Internal("applyWrites missing write item".into()))?;
                let start = write_item_raw.as_ptr() as usize - body_str.as_ptr() as usize;
                start..start + write_item_raw.len()
            };
            prepared_writes.push((item_id.as_str(), payload, body, write_range));
        }
        let dequeued_covered = !covered_item_ids.is_empty();
        if dequeued_covered {
            db.write_tx(|tx| {
                for item_id in &covered_item_ids {
                    tx.dequeue_labyrinth_item(item_id)?;
                }
                Ok(())
            })?;
        }

        const MAX_ITEMS_PER_APPLY_WRITES: usize = 25;
        let mut flushed = 0u32;
        for chunk in prepared_writes.chunks(MAX_ITEMS_PER_APPLY_WRITES) {
            if chunk.len() > 1 {
                let space_json = serde_json::to_string(space)
                    .map_err(|e| MLSError::Internal(format!("serialize batch applyWrites: {e}")))?;
                let repo_json = serde_json::to_string(&self.account_did)
                    .map_err(|e| MLSError::Internal(format!("serialize batch applyWrites: {e}")))?;
                let total_writes_bytes: usize =
                    chunk.iter().map(|(_, _, _, range)| range.len() + 1).sum();
                let mut combined_body = Vec::with_capacity(
                    space_json.len() + repo_json.len() + total_writes_bytes + 48,
                );
                combined_body.extend_from_slice(b"{\"space\":");
                combined_body.extend_from_slice(space_json.as_bytes());
                combined_body.extend_from_slice(b",\"repo\":");
                combined_body.extend_from_slice(repo_json.as_bytes());
                combined_body.extend_from_slice(b",\"validate\":false,\"writes\":[");
                for (idx, (_, _, single_body, range)) in chunk.iter().enumerate() {
                    if idx > 0 {
                        combined_body.push(b',');
                    }
                    combined_body.extend_from_slice(&single_body[range.clone()]);
                }
                combined_body.extend_from_slice(b"]}");
                let (status, _) = self
                    .pds_post_json(session_token, APPLY_WRITES, combined_body)
                    .await?;
                if (200..300).contains(&status) {
                    db.write_tx(|tx| {
                        for (item_id, _, _, _) in chunk {
                            tx.dequeue_labyrinth_item(item_id)?;
                        }
                        Ok(())
                    })?;
                    flushed = flushed.saturating_add(chunk.len() as u32);
                    continue;
                }
            }
            // Single-item path or per-item fallback. Bare HTTP 409 is NEVER treated as archived
            // (`acf_d5c49aa0`); only an explicit `RecordAlreadyExists` error triggers an
            // authenticated Space `getRecord` read-back verifying commitment & MEK payload match.
            let mut succeeded_ids: Vec<&str> = Vec::with_capacity(chunk.len());
            let mut chunk_err = None;
            for (item_id, payload, single_body, write_range) in chunk {
                let (status, response) = self
                    .pds_post_json(session_token, APPLY_WRITES, single_body.clone())
                    .await?;
                if (200..300).contains(&status) {
                    succeeded_ids.push(*item_id);
                    flushed = flushed.saturating_add(1);
                    continue;
                }
                if crate::security_policy::is_record_already_exists_response(status, &response) {
                    let rkey =
                        serde_json::from_slice::<ApplyWriteRkey>(&single_body[write_range.clone()])
                            .ok()
                            .and_then(|w| w.rkey)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                MLSError::Internal("applyWrites write item missing rkey".into())
                            })?;
                    match self
                        .verify_existing_space_batch_record(
                            gateway, space, &rkey, payload, &mek, signer,
                        )
                        .await
                    {
                        Ok(()) => {
                            succeeded_ids.push(*item_id);
                            flushed = flushed.saturating_add(1);
                            continue;
                        }
                        Err(err) => {
                            chunk_err = Some(err);
                            break;
                        }
                    }
                }
                chunk_err = Some(MLSError::Internal(format!(
                    "batch applyWrites returned HTTP {status}: {}",
                    String::from_utf8_lossy(&response)
                )));
                break;
            }
            if !succeeded_ids.is_empty() {
                db.write_tx(|tx| {
                    for item_id in &succeeded_ids {
                        tx.dequeue_labyrinth_item(item_id)?;
                    }
                    Ok(())
                })?;
            }
            if let Some(err) = chunk_err {
                return Err(err);
            }
        }
        Ok((flushed, dequeued_covered))
    }

    async fn verify_existing_space_batch_record(
        &self,
        gateway: &Arc<WebArchiveGateway>,
        space: &str,
        rkey: &str,
        payload: &QueuedLabyrinthArchivePayload,
        mek: &Mek,
        signer: &Arc<WebArchiveSigner>,
    ) -> Result<(), MLSError> {
        let enc = chat_wire::urlencode_form_component;
        gateway.verified_inventories.borrow_mut().remove(space);
        let path = format!(
            "/xrpc/com.atproto.space.getRecord?space={}&repo={}&collection={}&rkey={}",
            enc(space),
            enc(&self.account_did),
            enc(nsid::BATCH),
            enc(rkey),
        );
        let resp = gateway
            .execute_authenticated_space(LabyrinthSpaceRequest {
                method: "GET".into(),
                nsid: "com.atproto.space.getRecord".into(),
                path,
                headers: Vec::new(),
                content_type: None,
                body: None,
            })
            .await
            .map_err(|e| {
                MLSError::Cryptography(format!(
                    "RecordAlreadyExists read-back getRecord({space}, {rkey}) failed: {e}"
                ))
            })?;
        if resp.status != 200 {
            return Err(MLSError::Cryptography(format!(
                "RecordAlreadyExists read-back getRecord({space}, {rkey}) returned HTTP {}",
                resp.status
            )));
        }
        let get_json: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            MLSError::Cryptography(format!("RecordAlreadyExists getRecord JSON invalid: {e}"))
        })?;
        let val = get_json.get("value").cloned().ok_or_else(|| {
            MLSError::Cryptography("RecordAlreadyExists getRecord missing value".into())
        })?;
        let existing_batch: labyrinth::records::Batch =
            serde_json::from_value(val).map_err(|e| {
                MLSError::Cryptography(format!("RecordAlreadyExists Batch record malformed: {e}"))
            })?;
        let messages = existing_batch.to_messages().map_err(|e| {
            MLSError::Cryptography(format!("RecordAlreadyExists Batch to_messages failed: {e}"))
        })?;
        if existing_batch.thread_id != payload.conversation_id || messages.len() != 1 {
            return Err(MLSError::Cryptography(
                "RecordAlreadyExists Space Batch thread_id or message count mismatch".into(),
            ));
        }
        let sealed = &messages[0];
        if sealed.message_id != payload.message_id || sealed.sender_transport_pub != signer.public {
            return Err(MLSError::Cryptography(
                "RecordAlreadyExists Space Batch message_id or sender transport key mismatch"
                    .into(),
            ));
        }
        let expected_nonce_32: [u8; 32] = STANDARD
            .decode(payload.frame_nonce_b64.as_deref().ok_or_else(|| {
                MLSError::Cryptography("archive payload missing frame nonce".into())
            })?)
            .map_err(|e| MLSError::Cryptography(format!("archive frame nonce: {e}")))?
            .try_into()
            .map_err(|_| MLSError::Cryptography("archive frame nonce must be 32 bytes".into()))?;
        let stored_receipt: chat_wire::StoredArchivedReceipt =
            serde_json::from_str(payload.sequencer_receipt_json.as_deref().ok_or_else(|| {
                MLSError::Cryptography("archive payload missing verified I13 receipt".into())
            })?)
            .map_err(|e| MLSError::Cryptography(format!("archive I13 receipt: {e}")))?;
        let expected_archived = stored_receipt.to_labyrinth_archived()?;
        if sealed.sequencer_receipt.as_ref() != Some(&expected_archived) {
            return Err(MLSError::Cryptography(
                "RecordAlreadyExists Space Batch sequencerReceipt/commitment mismatch".into(),
            ));
        }
        let (opened_nonce, opened_frame) =
            labyrinth::message::open_sender_committed(sealed, &payload.conversation_id, mek)
                .map_err(|e| {
                    MLSError::Cryptography(format!(
                        "RecordAlreadyExists Space Batch failed MEK/signature verification: {e}"
                    ))
                })?;
        if opened_nonce != expected_nonce_32
            || opened_frame.as_slice() != payload.labyrinth_frame_json.as_bytes()
        {
            return Err(MLSError::Cryptography(
                "RecordAlreadyExists Space Batch frame commitment plaintext mismatch".into(),
            ));
        }
        Ok(())
    }

    /// This client's account, endpoints, HTTP client, and shared protected database.
    fn http_view(&self) -> WasmMlsClient {
        WasmMlsClient {
            account_did: self.account_did.clone(),
            account_did_hash: self.account_did_hash.clone(),
            device_id: self.device_id.clone(),
            home_ds_did: self.home_ds_did.clone(),
            home_ds_endpoint: self.home_ds_endpoint.clone(),
            pds_endpoint: self.pds_endpoint.clone(),
            auth_token: self.auth_token.clone(),
            petrel_auth: self.petrel_auth.clone(),
            http: self.http.clone(),
            db: self
                .db
                .as_ref()
                .map(|db| WasmAccountDb::new(db.backend().clone())),
            pending_otc_initiator: RefCell::new(None),
            pending_otc_offer_digits: RefCell::new(None),
            room_sync: self.room_sync.clone(),
            did_verify_locks: self.did_verify_locks.clone(),
            archive_flush: Rc::clone(&self.archive_flush),
            recovery_changes: Rc::clone(&self.recovery_changes),
            epoch_roster_cache: RefCell::new(std::collections::HashMap::new()),
            peer_floor_cache: Rc::clone(&self.peer_floor_cache),
            peer_floor_group_loads: Rc::clone(&self.peer_floor_group_loads),
            last_read_states: RefCell::new(std::collections::HashMap::new()),
            service_auth_pool: Rc::clone(&self.service_auth_pool),
            space_credential_cache: Rc::clone(&self.space_credential_cache),
            pds_device_key_cache: Rc::clone(&self.pds_device_key_cache),
            archive_gateway_generation: Rc::clone(&self.archive_gateway_generation),
            archive_gateway: Rc::new(RefCell::new(None)),
            mailbox_session: Rc::new(futures_util::lock::Mutex::new(None)),
            platform_change_observer: Rc::clone(&self.platform_change_observer),
            reported_unrecognized_own_devices: Rc::clone(&self.reported_unrecognized_own_devices),
            local_state_was_reset: self.local_state_was_reset,
            pending_erasure_db_path: None,
            session_member_did: Rc::clone(&self.session_member_did),
            channel_send_holds: self.channel_send_holds.clone(),
        }
    }
}

/// Split a Space attachment locator into `(spaceURI, repoDID, cid)`.
///
/// Accepts both shapes Catbird iOS reads (`MLSSpaceBlobLocator.parse`):
/// `"{spaceURI}|{repoDID}|{cid}"` and `"{spaceURI}/{repoDID}#{cid}"`.
pub(crate) fn split_attachment_locator(locator: &str) -> Option<(&str, &str, &str)> {
    let trimmed = locator.trim();
    if trimmed.contains('|') {
        let mut parts = trimmed.splitn(3, '|');
        let (space, repo, cid) = (parts.next()?, parts.next()?, parts.next()?);
        return (!space.trim().is_empty() && !repo.trim().is_empty() && !cid.trim().is_empty())
            .then_some((space, repo, cid));
    }
    let (before_hash, cid) = trimmed.split_once('#')?;
    let (space, repo) = before_hash.rsplit_once('/')?;
    (!space.is_empty() && !repo.is_empty() && !cid.is_empty()).then_some((space, repo, cid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn archive_gateway_reused_across_calls_and_invalidated_on_auth_rotation() {
        let client = crate::WasmMlsClient::open_in_memory_for_test(
            "did:plc:aliceaaaaaaaaaaaaaaaaaaa".into(),
            "00000000-0000-4000-8000-000000000002".into(),
            "did:web:ds.catbird.test".into(),
            "https://ds.catbird.test".into(),
            "https://pds.catbird.test".into(),
            "22".repeat(32),
        )
        .expect("open in-memory client");
        client.set_auth_token(Some("session-token-a".into()));

        // Store an enrolled archive signer key so `wasm_archive_deps_with_gateway` can build a gateway.
        let signer = openmls_basic_credential::SignatureKeyPair::new(
            crate::protocol::CIPHERSUITE.signature_algorithm(),
        )
        .expect("generate signer");
        let db = client.require_db_mls().expect("db");
        let ts = now_ms();
        db.write_tx(|tx| {
            tx.put_labyrinth_state(
                "device_signer_json",
                &serde_json::to_vec(&signer).expect("serialize signer"),
                ts,
            )?;
            tx.put_account_meta("auth_generation", "1", ts)?;
            Ok(())
        })
        .expect("seed enrolled signer");

        let (_, gw1) = client
            .wasm_archive_deps_with_gateway()
            .expect("first gateway");
        let (_, gw2) = client
            .wasm_archive_deps_with_gateway()
            .expect("second gateway");
        assert!(
            Arc::ptr_eq(&gw1, &gw2),
            "consecutive calls must reuse the same WebArchiveGateway instance"
        );

        // Rotating auth token must invalidate the cached gateway.
        client.set_auth_token(Some("session-token-b".into()));
        let (_, gw3) = client
            .wasm_archive_deps_with_gateway()
            .expect("gateway after rotation");
        assert!(
            !Arc::ptr_eq(&gw1, &gw3),
            "auth token rotation must create a fresh WebArchiveGateway"
        );

        // Explicit invalidation must also replace the cached gateway.
        client.invalidate_archive_gateway();
        let (_, gw4) = client
            .wasm_archive_deps_with_gateway()
            .expect("gateway after explicit invalidation");
        assert!(
            !Arc::ptr_eq(&gw3, &gw4),
            "invalidate_archive_gateway must create a fresh WebArchiveGateway"
        );
    }

    #[wasm_bindgen_test]
    fn preverified_conversation_deletions_tracks_pinned_sequencer_pairs() {
        let mut verified = BTreeSet::new();
        verified.insert(("did:web:ds.catbird.test".to_string(), 12i64));
        let preverified = PreverifiedConversationDeletions {
            state: None,
            deleted_dids: BTreeMap::new(),
            verified_entries: verified,
        };
        assert!(preverified
            .verified_entries
            .contains(&("did:web:ds.catbird.test".to_string(), 12)));
        assert!(!preverified
            .verified_entries
            .contains(&("did:web:other.catbird.test".to_string(), 12)));
        assert!(!preverified
            .verified_entries
            .contains(&("did:web:ds.catbird.test".to_string(), 13)));
    }
}

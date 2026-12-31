//! Async network, `I4`/`I13`/`I14` verification, `C33` consent, Labyrinth Space archival,
//! and `sync()` catch-up methods for `WasmMlsClient` (`Spec §6.3`, `I6`).

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use futures_util::stream::{self, StreamExt};
use openmls::prelude::tls_codec::Deserialize as TlsDeserialize;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use catbird_mls::canonical_transport::{
    canonical_application_aad_bytes, derive_key_id, CanonicalOperation,
};
use catbird_mls::chat_v2::ids::BareDid;
use catbird_mls::chat_v2::transcript::direct_request::{self as dr_transcript, DirectRequestKind};
use catbird_mls::chat_v2::transcript::SignedMutationKind;
use catbird_mls::chat_v2::wire::ACCOUNT_DELETED_ENTRY_KIND;
use catbird_mls::client::deletion_authority::{
    self as deletion_authority, AppliedAccountDeletion, DeletionActorWrite,
    UnverifiedAccountDeletion, UnverifiedDeletionReason,
};
use catbird_mls::client::invite_link::{
    self, InviteLinkMode, VerifiedActiveInviteLink, VerifiedInviteLinkTable,
};
use catbird_mls::client::send_counter::{
    advance_epoch_chain, classify_peer_send_counter, peer_send_continuity_key,
    peer_send_continuity_prefix, select_peer_counter_prior, send_counter_epoch_chain_key,
    send_counter_gap_key, EpochChain, PeerCounterContinuity, PeerCounterVerdict,
    SendCounterEvidence,
};
use catbird_mls::client::{chat_wire, QueuedLabyrinthArchivePayload};
use catbird_mls::direct_request_bootstrap::{
    DirectRequestBootstrap, DirectRequestIntroductionResult, DirectRequestWelcomeInput,
    C33_OPENING_UNAVAILABLE,
};
use catbird_mls::direct_request_shared_crypto::decrypt_introduction_with_provider;
use catbird_mls::messaging::receive::{
    extract_plaintext_body_and_verify_aad, verify_application_aad_archive_evidence,
    OriginalSenderArchiveAttestationEnvelope, PrivateMessagePlaintextEnvelope,
};
use catbird_mls::storage::driver_wasm::{WasmAccountDb, WasmSqlBackend};
use catbird_mls::storage::{
    ConversationRow, KvWriteOverlay, MessageRow, OpenMlsKvProvider, OpenMlsKvStorage, RequestRow,
};
use catbird_mls::MLSMessagePayload;
use catbird_mls::{ConversationSyncFailure, MLSError};

use crate::sqlite_conn::SqliteConn;
use crate::wasm_archive_policy;
use crate::wasm_client::{now_ms, WasmMlsClient};
use crate::wasm_client_invite_links::{
    clear_staged_invite_create, forget_local_invite_secret, queue_invite_secret_upload,
};
use crate::wasm_client_mutations::{
    build_commit_transition_envelope, conversation_close_key, get_commit_transition,
    is_terminal_refusal, pending_send_key, prune_commit_transitions, remove_group_creation_journal,
    stage_mls_commit_in_overlay, CommitEnvelopeParams, CommitStageContext, CommitTransitionSpec,
};
use crate::wasm_util::{race_with_timeout, uuid_v4};

const MAX_DID_DOCUMENT_BYTES: usize = 64 * 1024;
const DID_DOC_CACHE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const DID_DOC_CACHE_SOURCE: &str = "strict-v1";
const DECLARATION_COLLECTION: &str = "blue.catbird.chat.declaration";
const DECLARATION_RKEY: &str = "self";
pub(crate) const MAX_CONCURRENT_ROOM_TASKS: usize = 6;

struct ReleaseInFlightGuard<'a> {
    pool: &'a std::cell::RefCell<crate::wasm_client::ServiceAuthTokenPool>,
    nsid: String,
    generation: u64,
    remaining: usize,
}

impl ReleaseInFlightGuard<'_> {
    fn release_now(&mut self) {
        if self.remaining > 0 {
            let count = std::mem::take(&mut self.remaining);
            self.pool
                .borrow_mut()
                .release_in_flight(&self.nsid, self.generation, count);
        }
    }
}

impl Drop for ReleaseInFlightGuard<'_> {
    fn drop(&mut self) {
        self.release_now();
    }
}

struct VerifiedPdsDeviceRecords {
    pds_endpoint: String,
    atproto_key: Option<atproto_spaces::tokens::SpaceVerifyingKey>,
    allow_test_fallback: bool,
    entries: Vec<(String, Vec<u8>, Value)>,
    enrolled_map: BTreeMap<String, Vec<u8>>,
}

fn leaf_recovery_requests<'a>(state: &'a Value, target_request_id: Option<&str>) -> Vec<&'a Value> {
    let mut requests: Vec<&Value> = state["pendingLeafRecoveryRequests"]
        .as_array()
        .map(|requests| {
            requests
                .iter()
                .filter(|request| {
                    target_request_id
                        .is_none_or(|target| request["recoveryRequestId"].as_str() == Some(target))
                })
                .collect()
        })
        .unwrap_or_default();
    requests.sort_by_key(|request| request["requestedAt"].as_str());
    requests
}

/// Validate the complete page before processing any entry or following its cursor.
fn deletion_inventory_page(
    state: &Value,
    after: i64,
) -> Result<(Vec<(i64, &Value)>, Option<i64>), MLSError> {
    let page = state["accountDeletions"]
        .as_array()
        .ok_or_else(|| MLSError::Cryptography("missing deletion inventory page".into()))?;
    if page.len() > 100 {
        return Err(MLSError::Cryptography(
            "oversized deletion inventory page".into(),
        ));
    }
    let mut last = after;
    let mut entries = Vec::with_capacity(page.len());
    for entry in page {
        last = entry["seq"]
            .as_i64()
            .filter(|seq| *seq > last && *seq <= catbird_mls::chat_v2::ids::MAX_SAFE_INTEGER)
            .ok_or_else(|| MLSError::Cryptography("invalid deletion inventory order".into()))?;
        entries.push((last, entry));
    }
    let next = match state.get("deletionsCursor") {
        None => None,
        Some(cursor) if cursor.as_i64() == Some(last) && last > after => Some(last),
        _ => {
            return Err(MLSError::Cryptography(
                "invalid deletion inventory cursor".into(),
            ))
        }
    };
    Ok((entries, next))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WasmDidDocCacheMeta {
    source: String,
    fetched_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    atproto_key: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WasmProvenDeclaration {
    delivery_service: Option<String>,
    rev: String,
    proven_at_ms: i64,
}

#[derive(Deserialize)]
struct WasmDeclarationRecord {
    #[serde(rename = "$type")]
    record_type: Option<String>,
    #[serde(rename = "deliveryService")]
    delivery_service: Option<String>,
    #[serde(rename = "allowIncoming")]
    allow_incoming: Option<String>,
    #[serde(rename = "protocolVersion")]
    protocol_version: Option<String>,
    #[serde(rename = "createdAt")]
    created_at: Option<String>,
}

enum DeclarationReadError {
    Unreachable(MLSError),
    Invalid(MLSError),
}

fn did_doc_cache_key(did: &str) -> String {
    format!("did_doc:{did}")
}

fn did_doc_meta_key(did: &str) -> String {
    format!("did_doc_meta:{did}")
}

fn did_identity_changed_key(did: &str) -> String {
    format!("did_identity_changed:{did}")
}

fn atproto_key_multibase(doc: &Value, did: &str) -> Option<String> {
    let full_id = format!("{did}#atproto");
    doc.get("verificationMethod")?
        .as_array()?
        .iter()
        .find(|method| {
            matches!(
                method.get("id").and_then(Value::as_str),
                Some(id) if id == "#atproto" || id == full_id
            )
        })?
        .get("publicKeyMultibase")?
        .as_str()
        .map(str::to_owned)
}

fn declared_delivery_service(record_dagcbor: &[u8]) -> Result<String, MLSError> {
    let record: WasmDeclarationRecord = serde_ipld_dagcbor::from_slice(record_dagcbor)
        .map_err(|e| MLSError::Cryptography(format!("chat.declaration record: {e}")))?;
    if record.record_type.as_deref() != Some(DECLARATION_COLLECTION) {
        return Err(MLSError::Cryptography(
            "chat.declaration record has the wrong $type".into(),
        ));
    }
    if !matches!(
        record.allow_incoming.as_deref(),
        Some("all" | "none" | "following")
    ) || !matches!(record.protocol_version.as_deref(), Some("1" | "2"))
        || !record
            .created_at
            .as_deref()
            .is_some_and(|at| chrono::DateTime::parse_from_rfc3339(at).is_ok())
    {
        return Err(MLSError::Cryptography(
            "chat.declaration lacks required policy, protocol version or timestamp".into(),
        ));
    }
    let declared = record
        .delivery_service
        .map(|did| did.trim().to_owned())
        .filter(|did| !did.is_empty())
        .ok_or_else(|| {
            MLSError::Cryptography("chat.declaration names no delivery service".into())
        })?;
    catbird_mls::client::did_url::did_document_url(&declared).map_err(|e| {
        MLSError::Cryptography(format!(
            "chat.declaration delivery service is not a valid DID: {e}"
        ))
    })?;
    if declared.contains('#') {
        return Err(MLSError::Cryptography(
            "chat.declaration delivery service must be a bare DID".into(),
        ));
    }
    Ok(declared)
}
fn build_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(catbird_mls::messaging::receive::LIVE_MLS_PADDING_SIZE)
        .max_past_epochs(5)
        .sender_ratchet_configuration(
            catbird_mls::GroupConfig::default().sender_ratchet_configuration(),
        )
        .build()
}

/// Bare `I13` sequencing-authority DID named by a conversation state view.
fn state_view_sequencer_did(state: &Value) -> Option<&str> {
    state
        .get("sequencerDid")
        .and_then(Value::as_str)
        .filter(|did| did.starts_with("did:") && !did.contains('#'))
}

/// Stage the MLS Welcome message `welcome` against `provider`, optionally supplying an
/// out-of-band `RatchetTreeIn` fetched via `blue.catbird.chat.getRatchetTree` (`Spec §6.2 #1`).
/// OpenMLS verifies `tree_hash(ratchet_tree) == GroupContext.tree_hash` fail-closed (`O8`) and
/// verifies the GroupInfo signature over the recovery state attestation (`0xFF01`) under the
/// Welcome sender's leaf (`StagedWelcome::welcome_sender`).
fn stage_welcome_with_tree_and_ff03<P: OpenMlsProvider>(
    provider: &P,
    welcome: &[u8],
    oob_ratchet_tree: Option<openmls::treesync::RatchetTreeIn>,
    operation_secs: u64,
) -> Result<(StagedWelcome, Option<Vec<u8>>, Option<Vec<u8>>), MLSError> {
    let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::tls_deserialize_exact(welcome)
        .map_err(|e| MLSError::Cryptography(format!("deserialize Welcome: {e:?}")))?
        .extract()
    else {
        return Err(MLSError::Cryptography("not a Welcome".into()));
    };
    catbird_mls::sim_hooks::build_staged_welcome_with_extensions_at(
        provider,
        &build_join_config(),
        welcome,
        oob_ratchet_tree,
        operation_secs,
        Some(chat_wire::ROSTER_ATTESTATION_EXTENSION_TYPE),
        Some(chat_wire::HISTORY_KEYRING_TRANSFER_EXTENSION_TYPE),
    )
    .map_err(|e| MLSError::Cryptography(format!("stage Welcome: {e:?}")))
}

fn stage_welcome_with_tree<P: OpenMlsProvider>(
    provider: &P,
    welcome: &[u8],
    oob_ratchet_tree: Option<openmls::treesync::RatchetTreeIn>,
    operation_secs: u64,
) -> Result<(StagedWelcome, Option<Vec<u8>>), MLSError> {
    let (staged, first, _) =
        stage_welcome_with_tree_and_ff03(provider, welcome, oob_ratchet_tree, operation_secs)?;
    Ok((staged, first))
}

/// Convenience wrapper for inline-tree Welcomes.
fn stage_welcome<P: OpenMlsProvider>(
    provider: &P,
    welcome: &[u8],
    operation_secs: u64,
) -> Result<(StagedWelcome, Option<Vec<u8>>), MLSError> {
    stage_welcome_with_tree(provider, welcome, None, operation_secs)
}

fn require_browser_welcome_receipt_inputs(
    preparation_request_digest: &[u8; 32],
    published_receipt: &[u8],
    receipt_authority_did: &str,
    receipt_authority_key: &[u8],
) -> Result<(), MLSError> {
    if preparation_request_digest == &[0; 32]
        || published_receipt.is_empty()
        || receipt_authority_did.is_empty()
        || receipt_authority_key.is_empty()
    {
        return Err(MLSError::Cryptography(
            "C33 Welcome is missing verified publication receipt inputs".into(),
        ));
    }
    Ok(())
}

/// The outer signed send of an application entry, verified under its actor device's PDS key
/// (`I4`) and bound to this conversation and message id, before any effect.
fn verify_application_body(
    signed_request: &Value,
    entry: &Value,
    peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
    conversation_id: &str,
    message_id: &str,
) -> Result<Value, MLSError> {
    let body = &signed_request["body"];
    let did = body["actorDid"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("applicationSendBody missing actorDid".into()))?;
    let device = body["actorDeviceId"].as_str().ok_or_else(|| {
        MLSError::Cryptography("applicationSendBody missing actorDeviceId".into())
    })?;
    let (_, key) = peer_map
        .get(did)
        .and_then(|devices| devices.iter().find(|(id, _)| id == device))
        .ok_or_else(|| {
            MLSError::Cryptography("application outer sender key is not authorized".into())
        })?;
    let verified = chat_wire::verify_signed_mutation_body(
        signed_request,
        SignedMutationKind::ApplicationSend,
        key,
    )?;
    if verified["actorDid"] != did
        || verified["actorDeviceId"] != device
        || verified["messageId"] != message_id
        || verified["prior"]["conversationId"] != conversation_id
        || entry
            .get("conversationId")
            .and_then(Value::as_str)
            .is_some_and(|conversation| conversation != conversation_id)
    {
        return Err(MLSError::Cryptography(
            "signed application coordinates or sender mismatch".into(),
        ));
    }
    Ok(verified)
}

fn acceptance_refused(what: impl std::fmt::Display) -> MLSError {
    MLSError::Cryptography(format!("C33 acceptance: {what}"))
}

/// Contract B: a 2xx answer that sequences this device's own signed request (`submitted`, its
/// `{"signedRequest": ...}` request body) is evidence only of that request. Its `entry` must be
/// exactly it (the entry kind for its body, its conversation, the very wrapper this device
/// signed, so it verifies under this device's key) and its `coordinates` that request's signed
/// `next`. Returns the verified entry seq.
pub(crate) fn verify_own_entry_answer(answer: &Value, submitted: &Value) -> Result<i64, MLSError> {
    let refused =
        |what: String| MLSError::Cryptography(format!("unverified answer to own request: {what}"));
    let signed = &submitted["signedRequest"];
    let kind = signed
        .pointer("/body/$type")
        .and_then(Value::as_str)
        .and_then(SignedMutationKind::from_type_id)
        .ok_or_else(|| refused("no sequenced own request".into()))?;
    let entry_kind =
        chat_wire::entry_kind_of(kind).ok_or_else(|| refused("no sequenced own request".into()))?;
    let entry = answer
        .get("entry")
        .ok_or_else(|| refused("missing entry".into()))?;
    let submitted_signed = serde_json::to_vec(
        &chat_wire::normalize_signed_mutation_presentation(signed, kind)
            .map_err(|e| refused(format!("submitted signedRequest: {e}")))?,
    )?;
    let returned_signed = serde_json::to_vec(
        &chat_wire::normalize_signed_mutation_presentation(&entry["signedRequest"], kind)
            .map_err(|e| refused(format!("entry signedRequest: {e}")))?,
    )?;
    let body = &signed["body"];
    let expected_coordinate = body
        .get("next")
        .or_else(|| body.get("successor"))
        .or_else(|| body.get("retired"))
        .or_else(|| body.get("prior"))
        .or_else(|| entry.get("next"))
        .ok_or_else(|| refused("signed request has no coordinate".into()))?;
    let answer_coordinate = if kind == SignedMutationKind::LeaveRequest {
        if answer
            .pointer("/leaveRequest/leaveRequestId")
            .and_then(Value::as_str)
            != body["leaveRequestId"].as_str()
            || answer
                .pointer("/leaveRequest/requesterDid")
                .and_then(Value::as_str)
                != body["actorDid"].as_str()
        {
            return Err(refused(
                "durableLeaveRequestResult leaveRequest does not match signed request".into(),
            ));
        }
        answer
            .pointer("/leaveRequest/prior")
            .ok_or_else(|| refused("missing leaveRequest.prior coordinates".into()))?
    } else {
        answer
            .get("coordinates")
            .ok_or_else(|| refused("missing coordinates".into()))?
    };
    let canonical_answer_coord =
        chat_wire::canonicalize_wire_coordinate(answer_coordinate, None)
            .map_err(|e| refused(format!("invalid answer coordinates: {e}")))?;
    let canonical_expected_coord =
        chat_wire::canonicalize_wire_coordinate(expected_coordinate, None)
            .map_err(|e| refused(format!("invalid expected coordinates: {e}")))?;
    if entry["$type"] != entry_kind
        || returned_signed != submitted_signed
        || entry["conversationId"] != expected_coordinate["conversationId"]
        || canonical_answer_coord != canonical_expected_coord
    {
        return Err(refused(
            "its entry or coordinates are not this device's signed request".into(),
        ));
    }
    entry["seq"]
        .as_i64()
        .ok_or_else(|| refused("entry seq".into()))
}

pub(crate) struct SignedChatSubmission<'a> {
    pub(crate) device_id: &'a str,
    pub(crate) auth_generation: Option<i64>,
    pub(crate) operation: CanonicalOperation,
    pub(crate) body_value: &'a Value,
    pub(crate) signer: &'a SignatureKeyPair,
}

/// One conversation's sync pass, as its control-entry checks read it.
struct SyncPass<'a> {
    session_token: &'a str,
    canonical_dev_id: &'a str,
    signer: &'a SignatureKeyPair,
    cid: &'a str,
    /// The pass's entries, in seq order.
    batch: &'a [Value],
}

/// What one conversation's entry pass applied before it finished or stopped.
#[derive(Default)]
struct EntryPass {
    /// The seq of the last entry applied: the cursor the pass moved to.
    max_seq: i64,
    applied: u32,
    caught_up: bool,
    saw_c33_accept: bool,
    was_kicked: bool,
    was_closed: bool,
    /// A verified reset activation retired this device's leaf.
    was_retired: bool,
    /// Optional `conversationStateSnapshot` piggybacked on `getEntries` (`WP-2`).
    conversation_state: Option<Value>,
}

/// A verified control body names only `cid`: its `prior` (without one, its own
/// `conversationId`) and each `next`, `retired` and `successor` coordinate it carries.
fn binds_only(body: &Value, cid: &str) -> bool {
    body.get("prior").unwrap_or(body)["conversationId"].as_str() == Some(cid)
        && ["next", "retired", "successor"].iter().all(|field| {
            body.get(field)
                .is_none_or(|coordinate| coordinate["conversationId"].as_str() == Some(cid))
        })
}

fn inventory_retry_deadline(
    backend: &impl WasmSqlBackend,
    key: &str,
    now: i64,
) -> Result<(i64, bool), MLSError> {
    let raw = backend
        .get_account_meta(key)?
        .map(|value| value.parse::<i64>().map_err(|_| MLSError::StorageError))
        .transpose()?
        .unwrap_or(0);
    Ok(crate::security_policy::clamp_stored_retry_deadline_ms(
        now, raw,
    ))
}

fn map_commit_auth_err(err: crate::security_policy::CommitAuthError) -> MLSError {
    match err {
        crate::security_policy::CommitAuthError::RosterUnverified { conversation_id } => {
            MLSError::RosterUnverified { conversation_id }
        }
        crate::security_policy::CommitAuthError::InsufficientPermissions(msg) => {
            MLSError::insufficient_permissions(msg)
        }
        crate::security_policy::CommitAuthError::Rejected(msg) => {
            MLSError::Cryptography(format!("Commit entry: {msg}"))
        }
    }
}

/// Permission failures, malformed errors and throttles from other methods must stop the pass.
fn inventory_rate_limited(error: &MLSError) -> bool {
    let MLSError::Internal(message) = error else {
        return false;
    };
    let Some(body) =
        message.strip_prefix("GET blue.catbird.chat.getConversations returned HTTP 429: ")
    else {
        return false;
    };
    serde_json::from_str::<Value>(body).is_ok_and(|body| body["error"] == "RateLimited")
}

/// The protocol error code of an `mls-ds` refusal (a `ds_post_json` or `ds_signed_get` failure
/// reads "<METHOD> <nsid> returned HTTP <status>: <error JSON>"); `None` for any other error.
pub(crate) fn refusal_code(error: &MLSError) -> Option<String> {
    let MLSError::Internal(message) = error else {
        return None;
    };
    let (_, rest) = message.split_once(" returned HTTP ")?;
    let (_, body) = rest.split_once(": ")?;
    serde_json::from_str::<Value>(body).ok()?["error"]
        .as_str()
        .map(str::to_owned)
}

/// mls-ds refused a read because this device may not read the conversation's state (removed,
/// never entitled, or outside its membership interval): there is nothing for it to do there.
pub(crate) fn is_removal_refusal(error: &MLSError) -> bool {
    matches!(
        refusal_code(error).as_deref(),
        Some("ConversationNotFound" | "NotEntitled" | "AccessOutsideMembershipInterval")
    )
}

/// `cid`'s locally verified invite-link & pending `joinAdd` state (`O8`, `Spec §5.5`).
pub(crate) fn stored_invite_links(
    backend: &impl WasmSqlBackend,
    cid: &str,
) -> Result<VerifiedInviteLinkTable, MLSError> {
    match backend.get_account_meta(&invite_link::verified_invite_links_key(cid))? {
        Some(raw) => serde_json::from_str(&raw).map_err(MLSError::from),
        None => Ok(VerifiedInviteLinkTable::default()),
    }
}

pub(crate) fn stored_local_coordinates(
    backend: &impl WasmSqlBackend,
    cid: &str,
) -> Result<Option<Value>, MLSError> {
    backend
        .get_account_meta(&format!("conversation_coords:{cid}"))?
        .map(|raw| chat_wire::canonicalize_wire_coordinate(&serde_json::from_str(&raw)?, Some(cid)))
        .transpose()
}

pub(crate) fn invite_sync_entry_steps(
    tx: &impl WasmSqlBackend,
    conversation: &ConversationRow,
    seq: i64,
    prior: &Value,
    next: &Value,
    actor_did: &str,
    own: bool,
) -> Result<bool, MLSError> {
    if conversation.last_seq >= seq {
        return Ok(false);
    }
    let cid = &conversation.conversation_id;
    let local = stored_local_coordinates(tx, cid)?;
    let steps = chat_wire::steps_from_local(prior, next, local.as_ref(), own, cid)?;
    if steps {
        let roster = stored_roster(tx, cid)?;
        chat_wire::require_active_admin(roster.as_ref(), actor_did, cid)?;
    }
    Ok(steps)
}

pub(crate) fn store_invite_links(
    tx: &impl WasmSqlBackend,
    cid: &str,
    table: &VerifiedInviteLinkTable,
    ts: i64,
) -> Result<(), MLSError> {
    tx.put_account_meta(
        &invite_link::verified_invite_links_key(cid),
        &serde_json::to_string(table)?,
        ts,
    )
}

pub(crate) fn clear_invite_links(tx: &impl WasmSqlBackend, cid: &str) -> Result<(), MLSError> {
    tx.delete_account_meta(&invite_link::verified_invite_links_key(cid))
}

/// Record admin-driven removals (kicks) into the verified invite-link table (`Spec §5.5`) and
/// purge any pending `joinAdd` authorizations for removed DIDs. Never called for voluntary leaves.
pub(crate) fn record_invite_link_removals(
    tx: &impl WasmSqlBackend,
    cid: &str,
    removed_dids: &[String],
    removal_seq: i64,
    ts: i64,
) -> Result<(), MLSError> {
    if removed_dids.is_empty() || removal_seq <= 0 {
        return Ok(());
    }
    let mut table = stored_invite_links(tx, cid)?;
    if table.active.is_empty() && table.pending_join_adds.is_empty() {
        return Ok(());
    }
    let seq_u64 = removal_seq as u64;
    for did in removed_dids {
        table.apply_participant_removed(did, seq_u64)?;
    }
    store_invite_links(tx, cid, &table, ts)
}

/// Purge pending `joinAdd` authorizations for voluntarily leaving DIDs without adding them to
/// `deniedDidHashesAfterCreatedSeq` (voluntary leavers may rejoin via active invite links).
pub(crate) fn purge_pending_join_adds_for_dids(
    tx: &impl WasmSqlBackend,
    cid: &str,
    dids: &[String],
    ts: i64,
) -> Result<(), MLSError> {
    if dids.is_empty() {
        return Ok(());
    }
    let mut table = stored_invite_links(tx, cid)?;
    let before = table.pending_join_adds.len();
    table
        .pending_join_adds
        .retain(|_, auth| !dids.iter().any(|d| d == &auth.requester_did));
    if table.pending_join_adds.len() != before {
        store_invite_links(tx, cid, &table, ts)?;
    }
    Ok(())
}

/// Consume a verified `joinAdd` authorization after its `leafRecoveryFulfillmentEntry` lands.
pub(crate) fn consume_verified_join_add(
    tx: &impl WasmSqlBackend,
    cid: &str,
    recovery_request_id: &str,
    ts: i64,
) -> Result<(), MLSError> {
    let mut table = stored_invite_links(tx, cid)?;
    if table
        .pending_join_adds
        .remove(recovery_request_id)
        .is_some()
    {
        store_invite_links(tx, cid, &table, ts)?;
    }
    Ok(())
}

/// Apply an active-member admission from a verified `#inviteLinkRedemptionEntry` or
/// `#joinRequestApprovedEntry` to `cid`'s verified roster and admission marker.
pub(crate) fn apply_verified_invite_admission(
    tx: &impl WasmSqlBackend,
    cid: &str,
    actor_did: &str,
    entry_seq: i64,
    ts: i64,
) -> Result<(), MLSError> {
    let key = chat_wire::conversation_roster_key(cid);
    if let Some(stored) = tx.get_account_meta(&key)? {
        let mut roster: Value = serde_json::from_str(&stored)?;
        if let Some(obj) = roster.as_object_mut() {
            chat_wire::apply_active_member_admission(obj, actor_did);
        }
        let updated = roster.to_string();
        if updated != stored {
            tx.put_account_meta(&key, &updated, ts)?;
        }
    }
    tx.put_account_meta(
        &chat_wire::verified_participant_admission_key(cid, actor_did),
        "true",
        ts,
    )?;
    tx.put_account_meta(
        &chat_wire::invitation_closed_key(cid, actor_did),
        &entry_seq.to_string(),
        ts,
    )?;
    record_role_change_in_timeline(
        tx,
        cid,
        entry_seq,
        actor_did,
        catbird_mls::groups::lifecycle::MemberRole::Member,
        ts,
    )?;
    Ok(())
}

/// Load a channel's persisted immutable MLS control-log role & `postPolicy` timeline (`Spec §5.4`).
pub(crate) fn load_channel_role_timeline(
    tx: &impl WasmSqlBackend,
    cid: &str,
) -> Result<catbird_mls::workspaces::ChannelRoleTimeline, MLSError> {
    let key = catbird_mls::workspaces::channel_role_timeline_key(cid);
    match tx.get_account_meta(&key)? {
        Some(raw) => serde_json::from_str(&raw).map_err(|e| {
            MLSError::Internal(format!("decode channel role timeline for {cid}: {e}"))
        }),
        None => Ok(catbird_mls::workspaces::ChannelRoleTimeline::default()),
    }
}

fn save_channel_role_timeline(
    tx: &impl WasmSqlBackend,
    cid: &str,
    timeline: &catbird_mls::workspaces::ChannelRoleTimeline,
    now_ms: i64,
) -> Result<(), MLSError> {
    let key = catbird_mls::workspaces::channel_role_timeline_key(cid);
    let raw = serde_json::to_string(timeline)
        .map_err(|e| MLSError::Internal(format!("encode channel role timeline for {cid}: {e}")))?;
    tx.put_account_meta(&key, &raw, now_ms)
}

/// Record every active participant's verified MLS role from `roster` at control-log `seq`.
pub(crate) fn record_roster_roles_in_timeline(
    tx: &impl WasmSqlBackend,
    cid: &str,
    seq: i64,
    roster: &Value,
    now_ms: i64,
) -> Result<(), MLSError> {
    let Some(obj) = roster.as_object() else {
        return Ok(());
    };
    let mut timeline = load_channel_role_timeline(tx, cid)?;
    let mut changed = false;
    for (did, row) in obj {
        if row["status"].as_str() != Some("active") {
            continue;
        }
        let role = row["role"]
            .as_str()
            .and_then(|s| catbird_mls::groups::lifecycle::MemberRole::from_wire_str(s).ok())
            .unwrap_or(catbird_mls::groups::lifecycle::MemberRole::Member);
        if timeline.role_at_seq(did, seq) != Some(role) {
            timeline.record_role(seq, did, role, true)?;
            changed = true;
        }
    }
    if changed {
        save_channel_role_timeline(tx, cid, &timeline, now_ms)?;
    }
    Ok(())
}

/// Record a single verified role change at control-log `seq`.
pub(crate) fn record_role_change_in_timeline(
    tx: &impl WasmSqlBackend,
    cid: &str,
    seq: i64,
    user_did: &str,
    role: catbird_mls::groups::lifecycle::MemberRole,
    now_ms: i64,
) -> Result<(), MLSError> {
    let mut timeline = load_channel_role_timeline(tx, cid)?;
    if timeline.role_at_seq(user_did, seq) != Some(role) {
        timeline.record_role(seq, user_did, role, true)?;
        save_channel_role_timeline(tx, cid, &timeline, now_ms)?;
    }
    Ok(())
}

/// Record explicit `active: false` departures/removals in the channel's control-log timeline.
pub(crate) fn record_removed_dids_in_timeline(
    tx: &impl WasmSqlBackend,
    cid: &str,
    seq: i64,
    removed_dids: &[String],
    now_ms: i64,
) -> Result<(), MLSError> {
    if removed_dids.is_empty() {
        return Ok(());
    }
    let is_channel = tx
        .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
        .is_some_and(|k| k == "channel");
    if !is_channel
        && tx
            .get_account_meta(&catbird_mls::workspaces::channel_role_timeline_key(cid))?
            .is_none()
    {
        return Ok(());
    }
    let mut timeline = load_channel_role_timeline(tx, cid)?;
    let mut changed = false;
    for did in removed_dids {
        let prior_role = timeline
            .role_at_seq(did, seq.saturating_sub(1))
            .unwrap_or(catbird_mls::groups::lifecycle::MemberRole::Member);
        if timeline.role_at_seq(did, seq).is_some()
            || !timeline
                .role_events
                .iter()
                .any(|e| e.seq == seq && e.user_did == *did && !e.active)
        {
            timeline.record_role(seq, did, prior_role, false)?;
            changed = true;
        }
    }
    if changed {
        save_channel_role_timeline(tx, cid, &timeline, now_ms)?;
    }
    Ok(())
}

/// Record a verified `postPolicy` change from an admin-authored metadata snapshot at `seq`.
pub(crate) fn record_post_policy_in_timeline(
    tx: &impl WasmSqlBackend,
    cid: &str,
    seq: i64,
    post_policy: catbird_mls::metadata::ChannelPostPolicy,
    now_ms: i64,
) -> Result<(), MLSError> {
    let mut timeline = load_channel_role_timeline(tx, cid)?;
    if !timeline
        .policy_events
        .iter()
        .any(|e| e.seq == seq && e.post_policy == post_policy)
    {
        timeline.record_post_policy(seq, post_policy)?;
        save_channel_role_timeline(tx, cid, &timeline, now_ms)?;
    }
    Ok(())
}

/// Evaluate `postPolicy` against the sender's immutable MLS control-log role at `entry_seq`
/// (`Spec §5.4`).
///
/// Called strictly AFTER MLS decryption + per-sender counter advance + `I13` receipt verification
/// so that an unauthorized live message NEVER wedges `seq` or the sender's ratchet, and is instead
/// deterministically recorded as a policy rejection and excluded from `messages` and archive.
pub(crate) fn evaluate_channel_post_policy_in_tx(
    tx: &impl WasmSqlBackend,
    cid: &str,
    sender_did: &str,
    entry_seq: i64,
    message_id: &str,
    now_ms: i64,
) -> Result<bool, MLSError> {
    let is_channel = tx
        .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
        .is_some_and(|kind| kind == "channel");
    let stored_binding = tx
        .get_group_metadata(cid)?
        .as_ref()
        .map(chat_wire::group_metadata_v1_from_row)
        .and_then(|meta| meta.workspace_binding);
    if !is_channel && stored_binding.is_none() {
        return Ok(true);
    }
    let timeline = load_channel_role_timeline(tx, cid)?;
    let fallback_policy = stored_binding
        .map(|b| b.post_policy)
        .unwrap_or(catbird_mls::metadata::ChannelPostPolicy::AllMembers);
    let roster = stored_roster(tx, cid)?;
    let fallback_role = chat_wire::active_roster_role(roster.as_ref(), sender_did);

    match timeline.evaluate_post_at_seq(sender_did, entry_seq, fallback_policy, fallback_role) {
        catbird_mls::workspaces::PostPolicyCheckOutcome::Allowed { .. } => Ok(true),
        catbird_mls::workspaces::PostPolicyCheckOutcome::Rejected {
            sender_role,
            required_policy,
        } => {
            let rej_key = catbird_mls::workspaces::channel_post_policy_rejections_key(cid);
            let mut records: Vec<catbird_mls::workspaces::PostPolicyRejectionRecord> = tx
                .get_account_meta(&rej_key)?
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();
            if !records
                .iter()
                .any(|r| r.message_id == message_id && r.seq == entry_seq)
            {
                records.push(catbird_mls::workspaces::PostPolicyRejectionRecord {
                    conversation_id: cid.to_owned(),
                    message_id: message_id.to_owned(),
                    sender_did: sender_did.to_owned(),
                    seq: entry_seq,
                    sender_role_at_seq: sender_role,
                    required_policy,
                    rejected_at_ms: now_ms,
                });
                let encoded = serde_json::to_string(&records)?;
                tx.put_account_meta(&rej_key, &encoded, now_ms)?;
            }
            tracing::warn!(
                conversation_id = cid,
                message_id,
                sender_did,
                seq = entry_seq,
                ?sender_role,
                ?required_policy,
                "§5.4 postPolicy rejected unauthorized channel message (ratchet & seq advanced)"
            );
            Ok(false)
        }
    }
}

/// `cid`'s verified roster as `backend` holds it ([`chat_wire::conversation_roster_key`]);
/// `None` when this device never verified one.
pub(crate) fn stored_roster(
    backend: &impl WasmSqlBackend,
    cid: &str,
) -> Result<Option<Value>, MLSError> {
    backend
        .get_account_meta(&chat_wire::conversation_roster_key(cid))?
        .map(|raw| serde_json::from_str(&raw).map_err(MLSError::from))
        .transpose()
}

pub(crate) fn clear_roster_baseline(tx: &impl WasmSqlBackend, cid: &str) -> Result<(), MLSError> {
    if let Some(previous) = stored_roster(tx, cid)? {
        for did in previous
            .as_object()
            .into_iter()
            .flatten()
            .map(|(did, _)| did)
        {
            tx.delete_account_meta(&chat_wire::verified_participant_admission_key(cid, did))?;
        }
    }
    tx.delete_account_meta(&chat_wire::conversation_roster_key(cid))
}

/// Records a member-authenticated roster baseline for `cid`, replacing any. Active rows carry
/// admission authority to this device; pending rows carry only their immutable invitation
/// provenance. Old baseline markers are removed before the replacement is installed.
pub(crate) fn store_roster(
    tx: &impl WasmSqlBackend,
    cid: &str,
    roster: &Value,
    ts: i64,
) -> Result<(), MLSError> {
    clear_roster_baseline(tx, cid)?;
    tx.put_account_meta(
        &chat_wire::conversation_roster_key(cid),
        &roster.to_string(),
        ts,
    )?;
    for (did, row) in roster.as_object().into_iter().flatten() {
        if row["status"] == "active" {
            tx.put_account_meta(
                &chat_wire::verified_participant_admission_key(cid, did),
                "true",
                ts,
            )?;
        } else if row["status"] == "pending" {
            tx.delete_account_meta(&chat_wire::invitation_closed_key(cid, did))?;
        }
    }
    Ok(())
}

/// The participant effects of a verified `kind` body on `cid`'s verified roster
/// ([`chat_wire::apply_roster_effects`]), in the transaction that applies that body's transition,
/// once per transition. Without a verified roster there is nothing to keep current.
pub(crate) fn apply_verified_roster_effects(
    tx: &impl WasmSqlBackend,
    cid: &str,
    kind: SignedMutationKind,
    body: &Value,
    ts: i64,
) -> Result<(), MLSError> {
    let key = chat_wire::conversation_roster_key(cid);
    let acceptance_did = (kind == SignedMutationKind::ParticipantAcceptance)
        .then(|| body["actorDid"].as_str())
        .flatten();
    let Some(stored) = tx.get_account_meta(&key)? else {
        return Ok(());
    };
    let mut roster: Value = serde_json::from_str(&stored)?;
    let removed = chat_wire::removed_participants(kind, body);
    chat_wire::apply_roster_effects(&mut roster, kind, body);
    for (did, row) in roster.as_object().into_iter().flatten() {
        if row["status"] == "pending" {
            tx.delete_account_meta(&chat_wire::invitation_closed_key(cid, did))?;
        }
    }
    if let Some(did) = acceptance_did {
        tx.put_account_meta(
            &chat_wire::verified_participant_admission_key(cid, did),
            "true",
            ts,
        )?;
        if let (Some(dev_id), Some(key_id)) =
            (body["actorDeviceId"].as_str(), body["keyId"].as_str())
        {
            tx.put_account_meta(
                &chat_wire::verified_admitted_device_key(cid, did),
                &format!("{dev_id}|{key_id}"),
                ts,
            )?;
        }
    }
    for did in removed {
        tx.delete_account_meta(&chat_wire::verified_participant_admission_key(cid, &did))?;
        tx.delete_account_meta(&chat_wire::verified_admitted_device_key(cid, &did))?;
    }
    let updated = roster.to_string();
    if updated != stored {
        tx.put_account_meta(&key, &updated, ts)?;
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) enum BoundedHttpError {
    Transport(String),
    Timeout(u64),
    BodyTooLarge {
        limit: usize,
    },
    Redirected {
        requested_url: String,
        final_url: String,
    },
}

impl std::fmt::Display for BoundedHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(msg) => f.write_str(msg),
            Self::Timeout(ms) => write!(f, "HTTP request timed out after {ms}ms"),
            Self::BodyTooLarge { limit } => {
                write!(f, "HTTP response exceeded {limit}-byte streaming ceiling")
            }
            Self::Redirected {
                requested_url,
                final_url,
            } => write!(
                f,
                "HTTP request to `{requested_url}` was redirected to `{final_url}`; redirects are refused"
            ),
        }
    }
}

pub(crate) struct BoundedHttpOutput {
    pub(crate) status: u16,
    pub(crate) final_url: String,
    pub(crate) content_type: Option<String>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

/// A `mls-ds` answer of any status, for `c33_refused`, `ds_post_json`, and OD-1C to inspect.
pub(crate) struct DsResponse {
    pub(crate) status: u16,
    pub(crate) retry_after: Option<String>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

pub(crate) fn check_ds_post_json_status(
    nsid: &str,
    response: DsResponse,
) -> Result<Vec<u8>, MLSError> {
    if !(200..300).contains(&response.status) {
        return Err(MLSError::Internal(format!(
            "POST {nsid} returned HTTP {}: {}",
            response.status,
            String::from_utf8_lossy(&response.body)
        )));
    }
    Ok(response.body)
}

pub(crate) async fn send_bounded_http_typed(
    request: reqwest::RequestBuilder,
    max_2xx_bytes: usize,
    max_err_bytes: usize,
    timeout_ms: u64,
) -> Result<BoundedHttpOutput, BoundedHttpError> {
    use futures_util::StreamExt;

    let (client, built) = request
        .timeout(std::time::Duration::from_millis(timeout_ms))
        .build_split();
    let req = built.map_err(|e| BoundedHttpError::Transport(e.to_string()))?;
    let requested_url = req.url().as_str().to_owned();
    race_with_timeout(
        async move {
            let response = client
                .execute(req)
                .await
                .map_err(|e| BoundedHttpError::Transport(e.to_string()))?;
            let status = response.status().as_u16();
            let final_url = response.url().as_str().to_owned();
            if !crate::security_policy::endpoints_match(&final_url, &requested_url) {
                return Err(BoundedHttpError::Redirected {
                    requested_url,
                    final_url,
                });
            }
            let mut content_type = None;
            let mut headers = Vec::new();
            for (name, value) in response.headers() {
                if let Ok(val_str) = value.to_str() {
                    if name.as_str().eq_ignore_ascii_case("content-type") {
                        content_type = Some(val_str.to_owned());
                    }
                    headers.push((name.as_str().to_owned(), val_str.to_owned()));
                }
            }
            let is_2xx = (200..300).contains(&status);
            let limit = if is_2xx { max_2xx_bytes } else { max_err_bytes };
            if is_2xx
                && response
                    .content_length()
                    .is_some_and(|len| len > limit as u64)
            {
                return Err(BoundedHttpError::BodyTooLarge { limit });
            }
            let mut stream = response.bytes_stream();
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| BoundedHttpError::Transport(e.to_string()))?;
                if chunk.len() > limit.saturating_sub(bytes.len()) {
                    if is_2xx {
                        return Err(BoundedHttpError::BodyTooLarge { limit });
                    }
                    let take = limit.saturating_sub(bytes.len());
                    bytes.extend_from_slice(&chunk[..take]);
                    break;
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(BoundedHttpOutput {
                status,
                final_url,
                content_type,
                headers,
                body: bytes,
            })
        },
        timeout_ms,
    )
    .await
}

pub(crate) async fn send_bounded_http(
    request: reqwest::RequestBuilder,
    max_2xx_bytes: usize,
    max_err_bytes: usize,
    timeout_ms: u64,
) -> Result<BoundedHttpOutput, String> {
    send_bounded_http_typed(request, max_2xx_bytes, max_err_bytes, timeout_ms)
        .await
        .map_err(|e| e.to_string())
}

pub(crate) async fn bounded_pds_response(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, MLSError> {
    use futures_util::StreamExt;
    let unavailable = || MLSError::InvalidState("ArchiveDeletionInventoryUnavailable".into());
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(unavailable());
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| unavailable())?;
        if chunk.len() > limit - bytes.len() {
            return Err(unavailable());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(crate) fn advance_wasm_counter_epoch(
    tx: &SqliteConn,
    cid: &str,
    generation: i64,
    prior: u64,
    group: &MlsGroup,
    ts: i64,
) -> Result<(), MLSError> {
    let key = send_counter_epoch_chain_key(cid, generation);
    let next = group.epoch().as_u64();
    let old_chain = tx
        .get_account_meta(&key)?
        .as_deref()
        .and_then(EpochChain::decode);
    if old_chain.is_some_and(|c| c.current == next) {
        return Ok(());
    }
    let chain = advance_epoch_chain(old_chain, prior, next);
    tx.put_account_meta(&key, &chain.encode(), ts)?;
    let prefix = peer_send_continuity_prefix(cid, generation);
    let members: BTreeSet<_> = group
        .members()
        .map(|member| {
            chat_wire::parse_scoped_credential_did_device(member.credential.serialized_content())
        })
        .collect::<Result<_, _>>()?;
    for row in tx
        .query_text(
            "SELECT key, value_json FROM account_meta WHERE substr(key,1,length(?1))=?1",
            &[(1, &prefix)],
            2,
        )
        .map_err(|e| MLSError::Internal(e.to_string()))?
    {
        let (Some(key), Some(raw)) = (row[0].as_deref(), row[1].as_deref()) else {
            return Err(MLSError::Internal("empty peer counter metadata".into()));
        };
        let known: PeerCounterContinuity = serde_json::from_str(raw)?;
        if !group.is_active() || !members.contains(&(known.sender_did, known.sender_device_id)) {
            tx.delete_account_meta(key)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_wasm_peer_send_counter(
    tx: &(impl WasmSqlBackend + ?Sized),
    cid: &str,
    generation: i64,
    epoch: i64,
    seq: i64,
    sender_did: &str,
    sender_device_id: &str,
    send_counter: Option<u64>,
    recorded_at_ms: i64,
) -> Result<(), MLSError> {
    let epoch_u =
        u64::try_from(epoch).map_err(|_| MLSError::Cryptography("negative sender epoch".into()))?;
    let key =
        chat_wire::peer_send_counter_key(cid, generation, epoch, sender_did, sender_device_id);
    let continuity_key = peer_send_continuity_key(cid, generation, sender_did, sender_device_id);
    let known = tx
        .get_account_meta(&continuity_key)?
        .as_deref()
        .map(serde_json::from_str::<PeerCounterContinuity>)
        .transpose()?;
    let chain = tx
        .get_account_meta(&send_counter_epoch_chain_key(cid, generation))?
        .as_deref()
        .and_then(EpochChain::decode);
    let last = tx
        .get_account_meta(&key)?
        .as_deref()
        .map(str::parse::<u64>)
        .transpose()
        .map_err(|_| MLSError::Internal("invalid stored peer send counter".into()))?;
    let prior = select_peer_counter_prior(
        last,
        known.as_ref().map(|k| (k.counter, k.skipped, k.epoch)),
        chain,
        epoch_u,
    );
    let observation = |counter, skipped| PeerCounterContinuity {
        sender_did: sender_did.to_owned(),
        sender_device_id: sender_device_id.to_owned(),
        epoch: epoch_u,
        seq,
        skipped,
        counter,
    };
    let Some(send_counter) = send_counter else {
        if let Some(prior) = prior {
            tx.put_account_meta(
                &continuity_key,
                &serde_json::to_string(&observation(prior.last, prior.skipped.saturating_add(1)))?,
                recorded_at_ms,
            )?;
        } else {
            tx.delete_account_meta(&continuity_key)?;
        }
        return Ok(());
    };
    let verdict = classify_peer_send_counter(prior, send_counter)?;
    if !matches!(verdict, PeerCounterVerdict::Regressed { .. }) {
        tx.put_account_meta(&key, &send_counter.to_string(), recorded_at_ms)?;
        tx.put_account_meta(
            &continuity_key,
            &serde_json::to_string(&observation(send_counter, 0))?,
            recorded_at_ms,
        )?;
    }
    if let (true, Some(prior)) = (verdict.is_anomaly(), prior) {
        let (kind, expected) = match verdict {
            PeerCounterVerdict::Gap { expected, .. } => ("gap", Some(expected)),
            _ => ("regressed", None),
        };
        let evidence = SendCounterEvidence {
            conversation_id: cid.to_owned(),
            generation,
            epoch: u64::try_from(epoch).unwrap_or(0),
            seq,
            sender_did: sender_did.to_owned(),
            sender_device_id: sender_device_id.to_owned(),
            kind: kind.to_owned(),
            last: prior.last,
            skipped: prior.skipped,
            expected,
            received: send_counter,
            same_epoch: prior.same_epoch,
            recorded_at_ms,
        };
        let encoded = serde_json::to_string(&evidence)
            .map_err(|e| MLSError::Internal(format!("serialize sendCounter evidence: {e}")))?;
        tx.put_account_meta(&send_counter_gap_key(cid, seq), &encoded, recorded_at_ms)?;
    }
    Ok(())
}

type PermanentDecryptFailure = (&'static str, i64);
type VerifiedLeafMap = std::collections::HashMap<Vec<u8>, (String, String, Vec<u8>)>;

struct ApplicationEntryInput<'a> {
    entry_seq: i64,
    msg_id: &'a str,
    expected_rcpt_entry_id: &'a str,
    verified_body: &'a Value,
    rcpt_val: &'a Value,
    rcpt_key: &'a [u8],
    ct_bytes: &'a [u8],
    peer_counter: Option<&'a (i64, i64, String, String, u64)>,
    ts: i64,
}

struct ApplicationVerificationLookup<'a> {
    cid: &'a str,
    account_did: &'a str,
    peer_map: &'a BTreeMap<String, Vec<(String, Vec<u8>)>>,
    group_id_hex: &'a str,
    expected_member_dids: Option<&'a [String]>,
    verified_leaves: Option<&'a mut VerifiedLeafMap>,
}

/// Shared cryptographic verification and persistence pipeline for an unpruned
/// application entry. Leaves `tx.upsert_conversation(convo)` to the caller so
/// the batched fast path can coalesce conversation row flushes while the
/// single-entry fallback upserts once per transaction.
fn verify_and_persist_application_entry<K: catbird_mls::storage::KvBackend>(
    tx: &SqliteConn,
    provider: &OpenMlsKvProvider<K>,
    group: &mut MlsGroup,
    convo: &mut ConversationRow,
    entry: &ApplicationEntryInput<'_>,
    lookup: &mut ApplicationVerificationLookup<'_>,
) -> Result<(), (MLSError, Option<PermanentDecryptFailure>)> {
    let mut undecryptable: Option<PermanentDecryptFailure> = None;
    let result: Result<(), MLSError> = (|| {
        if let Some((generation, epoch, sender_did, sender_device_id, send_counter)) =
            entry.peer_counter
        {
            record_wasm_peer_send_counter(
                tx,
                lookup.cid,
                *generation,
                *epoch,
                entry.entry_seq,
                sender_did,
                sender_device_id,
                Some(*send_counter),
                entry.ts,
            )?;
        }
        let msg_in = MlsMessageIn::tls_deserialize_exact(entry.ct_bytes)
            .map_err(|e| MLSError::Cryptography(format!("deserialize app msg: {e:?}")))?;
        let proto = msg_in
            .try_into_protocol_message()
            .map_err(|e| MLSError::Cryptography(format!("app protocol msg: {e:?}")))?;
        let msg_epoch = proto.epoch().as_u64() as i64;
        let current_epoch = proto.epoch() == group.epoch();
        let processed = group.process_message(provider, proto).map_err(|e| {
            if current_epoch {
                undecryptable =
                    chat_wire::permanent_decrypt_failure(&e).map(|reason| (reason, msg_epoch));
            }
            MLSError::Cryptography(format!("decrypt app msg: {e:?}"))
        })?;
        let sender_cred_bytes = processed.credential().serialized_content().to_vec();
        let aad_bytes = processed.aad().to_vec();
        let signed_aad =
            canonical_application_aad_bytes(entry.verified_body.get("aad").ok_or_else(|| {
                MLSError::Cryptography("signed application body missing MLS AAD".into())
            })?)
            .map_err(|error| {
                MLSError::Cryptography(format!("invalid signed application AAD: {error}"))
            })?;
        if signed_aad != aad_bytes {
            return Err(MLSError::Cryptography(
                "decrypted MLS AAD differs from signed outer application AAD".into(),
            ));
        }
        let cached_leaf = lookup
            .verified_leaves
            .as_ref()
            .and_then(|leaves| leaves.get(&sender_cred_bytes))
            .cloned();
        let (sender_did, sender_dev_id, member_sig_key) = if let Some(cached) = cached_leaf {
            cached
        } else {
            let member = group
                .members()
                .find(|m| m.credential.serialized_content() == sender_cred_bytes.as_slice())
                .ok_or_else(|| {
                    MLSError::Cryptography(
                        "I4: applicationMessage sender leaf not in group roster".into(),
                    )
                })?;
            let (sdid, sdev) = chat_wire::verify_leaf_pds_map_i4(
                member.credential.serialized_content(),
                member.signature_key.as_slice(),
                lookup.peer_map,
            )?;
            let sig_bytes = member.signature_key.as_slice().to_vec();
            let triple = (sdid, sdev, sig_bytes);
            if let Some(leaves) = lookup.verified_leaves.as_deref_mut() {
                leaves.insert(sender_cred_bytes, triple.clone());
            }
            triple
        };
        if entry.verified_body["actorDid"].as_str() != Some(sender_did.as_str())
            || entry.verified_body["actorDeviceId"].as_str() != Some(sender_dev_id.as_str())
        {
            return Err(MLSError::Cryptography(
                "verified outer sender differs from decrypted MLS sender".into(),
            ));
        }
        let ProcessedMessageContent::ApplicationMessage(app_msg) = processed.into_content() else {
            return Err(MLSError::Cryptography("expected ApplicationMessage".into()));
        };
        let app_bytes = app_msg.into_bytes();
        let inner = PrivateMessagePlaintextEnvelope::from_padded_bytes(&app_bytes)?;
        let (_display_body, raw_json_str, verified_commitment_opt, original_sender_attestation) =
            extract_plaintext_body_and_verify_aad(&app_bytes, &aad_bytes)?;
        let json_str =
            crate::security_policy::sanitize_inbound_media_embed_json(&raw_json_str).into_owned();
        let verified_commitment = verified_commitment_opt.ok_or_else(|| {
            MLSError::Cryptography(
                "I13: applicationEntry missing verified AAD archiveCommitment".into(),
            )
        })?;
        let original_sender_attestation = original_sender_attestation.ok_or_else(|| {
            MLSError::Cryptography(
                "application message missing original sender archive attestation".into(),
            )
        })?;
        if original_sender_attestation.sender_did != sender_did
            || original_sender_attestation.sender_device_id != sender_dev_id
            || original_sender_attestation
                .sender_transport_public_key
                .as_slice()
                != member_sig_key.as_slice()
        {
            return Err(MLSError::Cryptography(
                "original sender attestation differs from decrypted MLS sender leaf".into(),
            ));
        }
        let (rcpt_seq, rcpt_generation, stored_receipt) =
            chat_wire::parse_and_verify_i13_sequencer_receipt(
                entry.rcpt_val,
                entry.rcpt_key,
                &convo.sequencer_did,
                lookup.cid,
                &convo.group_id,
                msg_epoch.max(0) as u64,
                entry.expected_rcpt_entry_id,
                entry.msg_id,
                &verified_commitment,
                Some(&original_sender_attestation),
            )?;
        if rcpt_seq as i64 != entry.entry_seq {
            return Err(MLSError::Cryptography(format!(
                "I13: receipt seq {rcpt_seq} != entry seq {}",
                entry.entry_seq
            )));
        }
        // The receipt's generation is not signed: bind it to the local conversation
        // so retained evidence only ever carries an authenticated generation.
        if rcpt_generation != convo.generation.max(0) as u64 {
            return Err(MLSError::Cryptography(
                "I13: receipt generation mismatch".into(),
            ));
        }
        let expected_member_dids = match lookup.expected_member_dids {
            Some(dids) => dids.to_vec(),
            None => crate::wasm_client_mutations::member_root_dids(group)?,
        };
        let labyrinth_frame_json = String::from_utf8(inner.canonical_payload_bytes)
            .map_err(|e| MLSError::Cryptography(format!("application archive frame: {e}")))?;
        let plaintext_json = received_plaintext_json(&labyrinth_frame_json, json_str);
        let evidence_key = format!("native.message:{}:{}", lookup.cid, entry.msg_id);
        let archive = QueuedLabyrinthArchivePayload {
            version: 1,
            message_id: entry.msg_id.to_string(),
            conversation_id: lookup.cid.to_string(),
            group_id_hex: lookup.group_id_hex.to_string(),
            epoch: msg_epoch,
            expected_member_dids,
            seq: entry.entry_seq,
            sender_did: sender_did.clone(),
            sender_device_id: sender_dev_id.clone(),
            sequencer_did: convo.sequencer_did.clone(),
            space_uri: convo.space_uri.clone(),
            plaintext_json: plaintext_json.clone(),
            labyrinth_frame_json,
            mls_ciphertext_b64: STANDARD.encode(entry.ct_bytes),
            frame_nonce_b64: Some(STANDARD.encode(inner.frame_nonce)),
            sequencer_receipt_json: Some(stored_receipt),
            original_sender_attestation_json: Some(
                serde_json::to_string(&original_sender_attestation).map_err(|error| {
                    MLSError::Internal(format!(
                        "serialize original sender archive attestation: {error}"
                    ))
                })?,
            ),
            created_at_ms: entry.ts,
        };

        // An archive restore can verify deletions before the live cursor
        // catches up. Process the ratchet and policy without reintroducing plaintext.
        if tx.archive_frame_covered(&archive)? {
            wasm_archive_policy::observe_frame(tx, &archive)?;
            convo.last_seq = convo.last_seq.max(entry.entry_seq);
            convo.updated_at_ms = entry.ts;
            return Ok(());
        }
        // Mandatory §5.4 postPolicy enforcement AFTER MLS decrypt + sendCounter + I13 receipt:
        // unauthorized messages advance seq & ratchet without wedging sync, are excluded from
        // `messages` and archive, and are recorded under `channel_post_policy_rejections_key`.
        if !evaluate_channel_post_policy_in_tx(
            tx,
            lookup.cid,
            &sender_did,
            entry.entry_seq,
            entry.msg_id,
            entry.ts,
        )? {
            convo.last_seq = convo.last_seq.max(entry.entry_seq);
            convo.updated_at_ms = entry.ts;
            return Ok(());
        }
        tx.insert_message(&MessageRow {
            message_id: entry.msg_id.to_string(),
            conversation_id: lookup.cid.to_string(),
            group_id: convo.group_id.clone(),
            epoch: msg_epoch,
            seq: entry.entry_seq,
            sender_did: sender_did.clone(),
            sender_device_id: sender_dev_id,
            plaintext_json,
            created_at_ms: entry.ts,
            is_own: sender_did == lookup.account_did,
        })?;
        let archive_bytes =
            serde_json::to_vec(&archive).map_err(|e| MLSError::Internal(e.to_string()))?;
        tx.put_labyrinth_state(&evidence_key, &archive_bytes, entry.ts)?;
        // Witness copy: pre-removal history must not depend on its sender flushing.
        // An own-account message stays the sending device's archive duty.
        if sender_did != lookup.account_did {
            let is_channel = tx
                .get_account_meta(&crate::security_policy::conversation_kind_key(lookup.cid))?
                .is_some_and(|k| k == "channel");
            let should_witness = if is_channel {
                crate::wasm_channel_archive::record_channel_witness_observation_and_select_tx(
                    tx,
                    lookup.cid,
                    convo.generation.max(0) as u64,
                    entry.entry_seq.max(0) as u64,
                    &sender_did,
                    lookup.account_did,
                    entry.ts,
                )?
            } else {
                true
            };
            if should_witness {
                wasm_archive_policy::enqueue_inbound_witness(tx, &archive)?;
            }
        } else {
            // A sibling's own message is its sending device's archive duty, but its
            // authenticated policy frame still applies to this device.
            wasm_archive_policy::observe_frame(tx, &archive)?;
        }
        convo.last_seq = convo.last_seq.max(entry.entry_seq);
        if sender_did != lookup.account_did {
            convo.unread_count = convo.unread_count.saturating_add(1);
        }
        convo.updated_at_ms = entry.ts;
        Ok(())
    })();
    result.map_err(|err| (err, undecryptable))
}

/// Preserve an authenticated, schema-valid structured `MLSMessagePayload::reaction` frame on the
/// receive path when pinned `catbird-mls::messaging::receive::parse_canonical_message_body` wraps
/// JSON without top-level `text`/`content` as `{"text": ...}`. Normal text (including JSON-looking
/// text) remains wrapped as text.
fn received_plaintext_json(labyrinth_frame_json: &str, parsed_json: String) -> String {
    if let Ok(payload) = MLSMessagePayload::decode(labyrinth_frame_json.as_bytes()) {
        if payload.version == 1
            && payload.message_type == catbird_mls::MLSMessageType::Reaction
            && payload.text.is_none()
            && payload.reaction.as_ref().is_some_and(|reaction| {
                !reaction.message_id.trim().is_empty() && !reaction.emoji.trim().is_empty()
            })
        {
            return labyrinth_frame_json.to_string();
        }
    }
    parsed_json
}

impl WasmMlsClient {
    pub(crate) fn effective_auth_token(&self) -> Option<zeroize::Zeroizing<String>> {
        if self.petrel_auth.borrow().is_some() {
            return Some(zeroize::Zeroizing::new("__petrel_oauth__".to_string()));
        }
        if let Some(tok) = self
            .auth_token
            .borrow()
            .as_ref()
            .filter(|s| !s.trim().is_empty())
        {
            return Some(tok.clone());
        }
        crate::public_api_auth_token()
    }

    pub(crate) fn canonical_uuid_v4_device_id(&self) -> Option<String> {
        if BareDid::parse(&self.account_did).is_err() {
            return None;
        }
        let uuid = uuid_v4(&self.device_id)?;
        Some(uuid.hyphenated().to_string())
    }

    pub(crate) fn live_session(&self) -> Option<(zeroize::Zeroizing<String>, String)> {
        Some((
            self.effective_auth_token()?,
            self.canonical_uuid_v4_device_id()?,
        ))
    }

    /// Live session for sends and group creation; there is no local-only fallback.
    pub(crate) fn require_live_session(
        &self,
    ) -> Result<(zeroize::Zeroizing<String>, String), MLSError> {
        let device = self
            .canonical_uuid_v4_device_id()
            .ok_or_else(|| MLSError::invalid_input("device_id must be a UUIDv4"))?;
        let token = self
            .effective_auth_token()
            .ok_or_else(|| MLSError::InvalidState("not authenticated: call setAuthToken".into()))?;
        Ok((token, device))
    }

    pub(crate) fn ds_base(&self) -> String {
        self.home_ds_endpoint.trim_end_matches('/').to_string()
    }

    pub(crate) fn pds_base(&self) -> String {
        self.pds_endpoint.trim_end_matches('/').to_string()
    }

    pub(crate) fn require_db_mls(&self) -> Result<&WasmAccountDb<Rc<SqliteConn>>, MLSError> {
        self.db.as_ref().ok_or(MLSError::ContextClosed)
    }

    pub(crate) fn load_enrolled_signer_and_auth_gen(
        &self,
    ) -> Result<(SignatureKeyPair, i64), MLSError> {
        let db = self.require_db_mls()?;
        let signer_raw = db
            .backend()
            .get_labyrinth_state("device_signer_json")?
            .ok_or_else(|| MLSError::InvalidState("WasmMlsClient is not enrolled".to_string()))?;
        let signer: SignatureKeyPair = serde_json::from_slice(&signer_raw)
            .map_err(|e| MLSError::Internal(format!("deserialize device_signer_json: {e}")))?;
        let auth_gen = db
            .backend()
            .get_account_meta("auth_generation")?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(1)
            .max(1);
        Ok((signer, auth_gen))
    }

    pub(crate) fn send_auth_scope_key(&self, session_token: &str) -> String {
        let aud_clean = self
            .home_ds_did
            .split('#')
            .next()
            .unwrap_or(&self.home_ds_did);
        if let Some(auth) = self.petrel_auth.borrow().as_ref() {
            return format!(
                "petrel:{:x}:{}:{}",
                Rc::as_ptr(auth) as usize,
                self.account_did,
                aud_clean
            );
        }
        let tok_hash = hex::encode(Sha256::digest(session_token.as_bytes()));
        format!("bearer:{tok_hash}:{}:{aud_clean}", self.account_did)
    }

    /// Mint a fresh DS service-auth token, returning `(jwt, was_real_service_token)`.
    /// Fails closed (`acf_95965bf9`): never falls back to forwarding `session_token`, binds `aud`
    /// to `<home_ds_did>#atproto_mls`, and bounds the PDS response to `<= 16 KiB`.
    async fn mint_fresh_ds_auth_token(
        &self,
        session_token: &str,
        nsid: &str,
    ) -> Result<(String, bool), MLSError> {
        let audience = crate::security_policy::format_ds_service_auth_audience(&self.home_ds_did)
            .map_err(MLSError::invalid_input)?;
        // Bind first: an `if let` scrutinee temporary (edition 2021) would keep
        // the `Ref` alive across the awaits below, so a concurrent
        // `bindPetrelAuth` would panic with "already borrowed".
        let petrel_auth = self.petrel_auth.borrow().clone();
        if let Some(auth) = petrel_auth {
            let tok = auth
                .service_token(&self.account_did, &audience, nsid)
                .await
                .map_err(MLSError::Internal)?;
            if tok.trim().is_empty() {
                return Err(MLSError::Internal(
                    "Petrel service_token returned an empty token".into(),
                ));
            }
            return Ok((tok, true));
        }
        let url = format!(
            "{}/xrpc/com.atproto.server.getServiceAuth?aud={}&lxm={}",
            self.pds_base(),
            chat_wire::urlencode_form_component(&audience),
            chat_wire::urlencode_form_component(nsid),
        );
        let out = send_bounded_http(
            self.http
                .get(&url)
                .bearer_auth(session_token)
                .header("Accept", "application/json"),
            crate::security_policy::MAX_SERVICE_AUTH_RESPONSE_BYTES,
            crate::security_policy::MAX_SERVICE_AUTH_RESPONSE_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("getServiceAuth({nsid}) failed: {e}")))?;
        let tok = crate::security_policy::parse_service_auth_response(
            out.status,
            &out.body,
            session_token,
        )
        .map_err(|e| MLSError::Internal(format!("getServiceAuth({nsid}): {e}")))?;
        Ok((tok, true))
    }

    /// Pre-warm a single-use (`<40s` max age, never reused) `sendMessage` service-auth
    /// token in the shared per-NSID pool (`WP-4`, `ENFORCE_JTI=true` safe).
    pub(crate) async fn warm_send_service_auth_impl(&self) -> Result<bool, MLSError> {
        const SEND_MESSAGE_NSID: &str = "blue.catbird.chat.sendMessage";

        let Some((session_token, _)) = self.live_session() else {
            return Ok(false);
        };
        if self.db.is_none() {
            return Ok(false);
        }
        let scope_key = self.send_auth_scope_key(&session_token);
        let now = now_ms();
        let has_fresh = self.service_auth_pool.borrow_mut().has_fresh(
            SEND_MESSAGE_NSID,
            &scope_key,
            now,
            crate::wasm_client::SERVICE_AUTH_WARM_REFRESH_THRESHOLD_MS,
        );
        if has_fresh {
            return Ok(true);
        }
        let Some(generation) = self
            .service_auth_pool
            .borrow_mut()
            .reserve_one_refresh_slot(SEND_MESSAGE_NSID, MAX_CONCURRENT_ROOM_TASKS, now)
        else {
            return Ok(false);
        };
        let mut guard = ReleaseInFlightGuard {
            pool: &self.service_auth_pool,
            nsid: SEND_MESSAGE_NSID.to_string(),
            generation,
            remaining: 1,
        };

        let minted_at_ms = now_ms();
        let (tok, is_real_service_token) = self
            .mint_fresh_ds_auth_token(&session_token, SEND_MESSAGE_NSID)
            .await?;
        guard.release_now();
        if !is_real_service_token || self.db.is_none() {
            return Ok(false);
        }
        let Some((cur_session_token, _)) = self.live_session() else {
            return Ok(false);
        };
        if self.send_auth_scope_key(&cur_session_token) != scope_key {
            return Ok(false);
        }
        let pushed = self.service_auth_pool.borrow_mut().push(
            SEND_MESSAGE_NSID,
            crate::wasm_client::PooledServiceAuthToken {
                scope_key,
                token: zeroize::Zeroizing::new(tok),
                minted_at_ms,
            },
            generation,
            MAX_CONCURRENT_ROOM_TASKS,
            now_ms(),
        );
        Ok(pushed)
    }

    /// Pre-warm up to `min(desired, MAX_CONCURRENT_ROOM_TASKS)` single-use service-auth tokens
    /// for `nsid`, bounded by both the per-NSID cap and the global pool cap.
    ///
    /// Best-effort: transient PDS errors are logged and do not fail the caller's batch sweep.
    pub(crate) async fn warm_service_auth_tokens(
        &self,
        session_token: &str,
        nsid: &str,
        desired: usize,
    ) -> usize {
        if desired == 0 || self.db.is_none() || self.live_session().is_none() {
            return 0;
        }
        let scope_key = self.send_auth_scope_key(session_token);
        let (to_spawn, generation) = self.service_auth_pool.borrow_mut().reserve_warm_slots(
            nsid,
            desired,
            MAX_CONCURRENT_ROOM_TASKS,
            now_ms(),
        );
        if to_spawn == 0 {
            return 0;
        }
        let guards: Vec<ReleaseInFlightGuard<'_>> = (0..to_spawn)
            .map(|_| ReleaseInFlightGuard {
                pool: &self.service_auth_pool,
                nsid: nsid.to_string(),
                generation,
                remaining: 1,
            })
            .collect();
        let minted: Vec<usize> = stream::iter(guards)
            .map(|mut guard| {
                let scope_key = &scope_key;
                async move {
                    let minted_at_ms = now_ms();
                    let res = self.mint_fresh_ds_auth_token(session_token, nsid).await;
                    guard.release_now();
                    match res {
                        Ok((tok, true)) => {
                            if self.db.is_none() {
                                return 0;
                            }
                            let Some((cur_session_token, _)) = self.live_session() else {
                                return 0;
                            };
                            if self.send_auth_scope_key(&cur_session_token) != *scope_key {
                                return 0;
                            }
                            let pushed = self.service_auth_pool.borrow_mut().push(
                                nsid,
                                crate::wasm_client::PooledServiceAuthToken {
                                    scope_key: scope_key.clone(),
                                    token: zeroize::Zeroizing::new(tok),
                                    minted_at_ms,
                                },
                                generation,
                                MAX_CONCURRENT_ROOM_TASKS,
                                now_ms(),
                            );
                            usize::from(pushed)
                        }
                        Ok((_, false)) => 0,
                        Err(error) => {
                            tracing::debug!(nsid, %error, "bounded service-auth pre-warm failed");
                            0
                        }
                    }
                }
            })
            .buffer_unordered(to_spawn)
            .collect()
            .await;
        minted.into_iter().sum()
    }

    pub(crate) async fn mint_ds_auth_token(
        &self,
        session_token: &str,
        nsid: &str,
    ) -> Result<String, MLSError> {
        let scope_key = self.send_auth_scope_key(session_token);
        let cached = self.service_auth_pool.borrow_mut().pop_valid(
            nsid,
            &scope_key,
            now_ms(),
            crate::wasm_client::SERVICE_AUTH_TOKEN_MAX_AGE_MS,
        );
        if let Some(token) = cached {
            return Ok((*token).clone());
        }
        let (tok, _) = self.mint_fresh_ds_auth_token(session_token, nsid).await?;
        Ok(tok)
    }

    /// POST JSON to `mls-ds` and return every answer with its status and `Retry-After`, so
    /// callers like `c33_refused` can decide. A transport failure stays an `Err`: its outcome is unknown.
    pub(crate) async fn ds_post_raw(
        &self,
        session_token: &str,
        nsid: &str,
        body: Vec<u8>,
    ) -> Result<DsResponse, MLSError> {
        let jwt = self.mint_ds_auth_token(session_token, nsid).await?;
        let url = format!("{}/xrpc/{nsid}", self.ds_base());
        let out = send_bounded_http(
            self.http
                .post(&url)
                .bearer_auth(&jwt)
                .header("Content-Type", "application/json")
                .body(body),
            catbird_mls::labyrinth::transport::MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("POST {nsid} failed: {e}")))?;
        let retry_after = out
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .map(|(_, val)| val.clone());
        Ok(DsResponse {
            status: out.status,
            retry_after,
            headers: out.headers,
            body: out.body,
        })
    }

    pub(crate) async fn ds_post_json(
        &self,
        session_token: &str,
        nsid: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        let response = self.ds_post_raw(session_token, nsid, body).await?;
        check_ds_post_json_status(nsid, response)
    }

    /// POST one signed clean-chat mutation and return its 2xx answer. An answer that sequences
    /// this device's own control must verify first ([`verify_own_entry_answer`]): any other answer
    /// is an error, so no caller moves its cursor, writes coordinates or merges a staged commit.
    pub(crate) async fn submit_signed_chat_op(
        &self,
        session_token: &str,
        device_id: &str,
        auth_generation: Option<i64>,
        operation: CanonicalOperation,
        body_value: &Value,
        signer: &SignatureKeyPair,
    ) -> Result<Value, MLSError> {
        self.submit_signed_chat_op_for_authority(
            session_token,
            SignedChatSubmission {
                device_id,
                auth_generation,
                operation,
                body_value,
                signer,
            },
            None,
        )
        .await
    }

    pub(crate) async fn submit_signed_chat_op_for_authority(
        &self,
        session_token: &str,
        submission: SignedChatSubmission<'_>,
        receipt_authority: Option<&str>,
    ) -> Result<Value, MLSError> {
        let SignedChatSubmission {
            device_id,
            auth_generation,
            operation,
            body_value,
            signer,
        } = submission;
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.account_did,
            device_id,
            auth_generation,
            operation,
            body_value,
            signer,
        )?;
        let nsid = prepared
            .path
            .strip_prefix("/xrpc/")
            .unwrap_or(&prepared.path)
            .to_string();
        self.submit_prepared_signed_chat_op_for_authority(
            session_token,
            operation,
            &nsid,
            prepared.body.unwrap_or_default(),
            signer.public(),
            receipt_authority,
        )
        .await
    }

    /// Submit already-signed bytes without rebuilding them. Group-creation recovery uses this
    /// after reopening so the DS sees exactly the request whose genesis state was journaled.
    pub(crate) async fn submit_prepared_signed_chat_op_for_authority(
        &self,
        session_token: &str,
        operation: CanonicalOperation,
        nsid: &str,
        request: Vec<u8>,
        signer_public_key: &[u8],
        receipt_authority: Option<&str>,
    ) -> Result<Value, MLSError> {
        let own_request = matches!(
            operation,
            CanonicalOperation::SubmitTransition
                | CanonicalOperation::CreateConversation
                | CanonicalOperation::AcceptConversation
                | CanonicalOperation::RevokeInviteLink
                | CanonicalOperation::RequestLeave
        )
        .then(|| serde_json::from_slice::<Value>(&request))
        .transpose()?;
        let od1c_ctx = if matches!(
            operation,
            CanonicalOperation::SendMessage
                | CanonicalOperation::SubmitTransition
                | CanonicalOperation::RequestLeafRecovery
                | CanonicalOperation::PublishTyping
        ) {
            let cid_opt = serde_json::from_slice::<Value>(&request)
                .ok()
                .and_then(|v| {
                    let body = v.pointer("/signedRequest/body").unwrap_or(&v);
                    body.get("prior")
                        .or_else(|| body.get("boundCoordinate"))
                        .or_else(|| body.get("next"))
                        .and_then(|c| c.get("conversationId"))
                        .and_then(Value::as_str)
                        .or_else(|| body.get("conversationId").and_then(Value::as_str))
                        .map(str::to_owned)
                });
            match cid_opt {
                Some(cid) => self.load_channel_od1c_binding_context(&cid)?,
                None => None,
            }
        } else {
            None
        };
        let force_mint_when_enabled = matches!(operation, CanonicalOperation::RequestLeafRecovery);
        let bytes = self
            .ds_post_json_with_od1c(
                session_token,
                nsid,
                request,
                od1c_ctx.as_ref().map(|(b, e)| (b, *e)),
                force_mint_when_enabled,
            )
            .await?;
        if bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
            return Err(MLSError::Internal(format!(
                "POST {nsid} returned empty response body"
            )));
        }
        let answer_value: Value = serde_json::from_slice(&bytes)
            .map_err(|e| MLSError::Internal(format!("parse {operation:?} JSON: {e}")))?;
        if let Some(submitted) = &own_request {
            let answer = match operation {
                CanonicalOperation::CreateConversation => &answer_value["result"],
                CanonicalOperation::RequestLeave => {
                    answer_value.get("result").ok_or_else(|| {
                        MLSError::Cryptography(
                            "unverified answer to own request: missing result".into(),
                        )
                    })?
                }
                _ => &answer_value,
            };
            verify_own_entry_answer(answer, submitted)?;
            let signed = &submitted["signedRequest"];
            let kind = signed
                .pointer("/body/$type")
                .and_then(Value::as_str)
                .and_then(SignedMutationKind::from_type_id)
                .ok_or_else(|| MLSError::Cryptography("own answer has no control kind".into()))?;
            let (verified_body, request_digest) =
                chat_wire::verify_signed_mutation_body_and_digest(signed, kind, signer_public_key)?;
            let cid = verified_body
                .get("next")
                .or_else(|| verified_body.get("prior"))
                .or_else(|| verified_body.get("successor"))
                .and_then(|coordinate| coordinate["conversationId"].as_str())
                .or_else(|| verified_body["conversationId"].as_str())
                .ok_or_else(|| {
                    MLSError::Cryptography("own control has no conversationId".into())
                })?;
            let sequencer_did = match receipt_authority {
                Some(authority) => authority.to_owned(),
                None => self
                    .require_db_mls()?
                    .backend()
                    .get_conversation(cid)?
                    .map(|conversation| conversation.sequencer_did)
                    .unwrap_or_else(|| self.home_ds_did.clone()),
            };
            self.verify_control_entry_receipt(
                session_token,
                &sequencer_did,
                cid,
                &answer["entry"],
                &verified_body,
                &request_digest,
            )
            .await?;
        }
        Ok(answer_value)
    }

    pub(crate) async fn ds_signed_get(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        nsid: &str,
        query_pairs: &[(&str, &str)],
        signer: &SignatureKeyPair,
    ) -> Result<Value, MLSError> {
        let inventory_key = (nsid == "blue.catbird.chat.getConversations").then(|| {
            format!(
                "inventory_retry_at_ms:{}:{canonical_dev_id}",
                self.home_ds_did
            )
        });
        if let Some(key) = &inventory_key {
            let now = now_ms();
            let db = self.require_db_mls()?;
            let (deadline, needs_rewrite) = inventory_retry_deadline(db.backend(), key, now)?;
            if needs_rewrite {
                db.write_tx(|tx| tx.put_account_meta(key, &deadline.to_string(), now))?;
            }
            if now < deadline {
                return Err(MLSError::Internal(format!(
                    r#"GET {nsid} returned HTTP 429: {{"error":"RateLimited","message":"RateLimited"}}"#
                )));
            }
        }
        let jwt = self.mint_ds_auth_token(session_token, nsid).await?;
        let canonical_query = chat_wire::canonical_query_string(query_pairs);
        let url = if canonical_query.is_empty() {
            format!("{}/xrpc/{nsid}", self.ds_base())
        } else {
            format!("{}/xrpc/{nsid}?{canonical_query}", self.ds_base())
        };
        let headers = chat_wire::build_chat_read_headers(
            nsid,
            &canonical_query,
            &self.account_did,
            canonical_dev_id,
            signer,
            now_ms(),
        )?;
        let mut req = self.http.get(&url).bearer_auth(&jwt);
        for h in &headers {
            req = req.header(&h.name, &h.value);
        }
        let out = send_bounded_http(
            req,
            catbird_mls::labyrinth::transport::MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("GET {nsid} failed: {e}")))?;
        let status = out.status;
        // Only this signed account inventory read uses the service's discovery quota.
        // Clamp `Retry-After` to `<= 900s` on both write and read (`acf_cb71d30e`).
        let retry_after = if inventory_key.is_some() && status == 429 {
            let header_val = out
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
                .map(|(_, val)| val.as_str());
            crate::security_policy::parse_clamped_retry_after_secs(header_val)
        } else {
            None
        };
        let bytes = out.body;
        if !(200..300).contains(&status) {
            if let (Some(key), Some(seconds)) = (inventory_key, retry_after) {
                if serde_json::from_slice::<Value>(&bytes)
                    .is_ok_and(|body| body["error"] == "RateLimited")
                {
                    let now = now_ms();
                    let deadline =
                        crate::security_policy::compute_clamped_retry_deadline_ms(now, seconds);
                    self.require_db_mls()?.write_tx(|tx| {
                        let (existing, rewrite) = inventory_retry_deadline(tx, &key, now)?;
                        if rewrite || deadline > existing {
                            tx.put_account_meta(&key, &deadline.to_string(), now)?;
                        }
                        Ok(())
                    })?;
                }
            }
            return Err(MLSError::Internal(format!(
                "GET {nsid} returned HTTP {status}: {}",
                String::from_utf8_lossy(&bytes)
            )));
        }
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(MLSError::Internal(format!(
                "GET {nsid} returned empty response body"
            )));
        }
        let val: Value = serde_json::from_slice(&bytes)
            .map_err(|e| MLSError::Internal(format!("parse {nsid} JSON: {e}")))?;
        Ok(val)
    }

    async fn pds_request(
        &self,
        session_token: &str,
        method: http::Method,
        path: &str,
        json_body: Option<Vec<u8>>,
    ) -> Result<(u16, Option<String>, Vec<u8>), MLSError> {
        // Bind first: an `if let` scrutinee temporary (edition 2021) would keep
        // the `Ref` alive across the awaits below, so a concurrent
        // `bindPetrelAuth` would panic with "already borrowed".
        let petrel_auth = self.petrel_auth.borrow().clone();
        if let Some(auth) = petrel_auth {
            let (nsid, params) =
                crate::wasm_auth::split_xrpc_path(path).map_err(MLSError::Internal)?;
            let body = json_body.map(|b| (bytes::Bytes::from(b), "application/json".to_string()));
            let resp = auth
                .pds_exchange(
                    &self.account_did,
                    method.clone(),
                    &nsid,
                    params,
                    http::HeaderMap::new(),
                    body,
                )
                .await
                .map_err(|e| {
                    MLSError::Internal(format!("{} {path} failed: {e}", method.as_str()))
                })?;
            let status = resp.status().as_u16();
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            return Ok((status, content_type, resp.into_body().to_vec()));
        }
        let method_str = method.as_str();
        let url = format!("{}{path}", self.pds_base());
        let mut req = match method {
            http::Method::POST => self.http.post(&url),
            http::Method::GET => self.http.get(&url),
            _ => {
                return Err(MLSError::Internal(format!(
                    "unsupported PDS HTTP method: {method_str}"
                )))
            }
        }
        .bearer_auth(session_token);
        if let Some(body) = json_body {
            req = req.header("Content-Type", "application/json").body(body);
        }
        let out = send_bounded_http(
            req,
            catbird_mls::labyrinth::transport::MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("{method_str} {path} failed: {e}")))?;
        Ok((out.status, out.content_type, out.body))
    }

    pub(crate) async fn pds_post_json(
        &self,
        session_token: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>), MLSError> {
        let (status, _, body) = self
            .pds_request(session_token, http::Method::POST, path, Some(body))
            .await?;
        Ok((status, body))
    }

    pub(crate) async fn pds_get(
        &self,
        session_token: &str,
        path: &str,
    ) -> Result<(u16, Option<String>, Vec<u8>), MLSError> {
        self.pds_request(session_token, http::Method::GET, path, None)
            .await
    }

    pub(crate) async fn pds_get_with_headers(
        &self,
        session_token: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), MLSError> {
        let petrel_auth = self.petrel_auth.borrow().clone();
        if let Some(auth) = petrel_auth {
            let (nsid, params) =
                crate::wasm_auth::split_xrpc_path(path).map_err(MLSError::Internal)?;
            let mut hmap = http::HeaderMap::new();
            for (k, v) in extra_headers {
                if let (Ok(name), Ok(val)) = (
                    http::header::HeaderName::from_bytes(k.as_bytes()),
                    http::header::HeaderValue::from_str(v),
                ) {
                    hmap.insert(name, val);
                }
            }
            let resp = auth
                .pds_exchange(
                    &self.account_did,
                    http::Method::GET,
                    &nsid,
                    params,
                    hmap,
                    None,
                )
                .await
                .map_err(|e| MLSError::Internal(format!("GET {path} failed: {e}")))?;
            let status = resp.status().as_u16();
            let headers = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|val| (k.as_str().to_owned(), val.to_owned()))
                })
                .collect();
            return Ok((status, headers, resp.into_body().to_vec()));
        }
        let url = format!("{}{path}", self.pds_base());
        let mut req = self.http.get(&url).bearer_auth(session_token);
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        let out = send_bounded_http(
            req,
            catbird_mls::labyrinth::transport::MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("GET {path} failed: {e}")))?;
        Ok((out.status, out.headers, out.body))
    }

    pub(crate) async fn resolve_did_document(
        &self,
        _session_token: &str,
        did: &str,
    ) -> Result<Option<Vec<u8>>, MLSError> {
        let clean_did = catbird_mls::client::did_url::bare_did(did);
        let url = catbird_mls::client::did_url::did_document_url(clean_did)
            .map_err(MLSError::invalid_input)?;
        let failure = match send_bounded_http_typed(
            self.http.get(&url),
            MAX_DID_DOCUMENT_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        {
            Err(BoundedHttpError::BodyTooLarge { .. }) => {
                return Err(MLSError::Cryptography(format!(
                    "DID document for `{clean_did}` exceeds {MAX_DID_DOCUMENT_BYTES} bytes"
                )));
            }
            Err(BoundedHttpError::Redirected { .. }) => {
                return Err(MLSError::Cryptography(format!(
                    "DID document fetch for `{clean_did}` was redirected; redirects are refused"
                )));
            }
            Ok(out) if !crate::security_policy::endpoints_match(&out.final_url, &url) => {
                return Err(MLSError::Cryptography(format!(
                    "DID document fetch for `{clean_did}` was redirected; redirects are refused"
                )));
            }
            Ok(out) if out.status == 200 => {
                let body = out.body;
                if body.len() > MAX_DID_DOCUMENT_BYTES {
                    return Err(MLSError::Cryptography(format!(
                        "DID document for `{clean_did}` exceeds {MAX_DID_DOCUMENT_BYTES} bytes"
                    )));
                }
                let doc_bytes = chat_wire::extract_did_doc_from_resolve_response(&body)?;
                let doc: Value = serde_json::from_slice(&doc_bytes).map_err(|e| {
                    MLSError::Cryptography(format!(
                        "invalid DID document JSON for `{clean_did}`: {e}"
                    ))
                })?;
                if doc.get("id").and_then(Value::as_str) != Some(clean_did) {
                    return Err(MLSError::Cryptography(format!(
                        "resolved DID document id {:?} does not match expected `{clean_did}`",
                        doc.get("id")
                    )));
                }
                let doc_text = std::str::from_utf8(&doc_bytes)
                    .map_err(|_| MLSError::Cryptography("DID document is not UTF-8".into()))?;
                let current_atproto_key = atproto_key_multibase(&doc, clean_did);
                let now = now_ms();
                let db = self.require_db_mls()?;
                let backend = db.backend();
                let cache_fresh_and_unchanged = backend
                    .get_account_meta(&did_doc_cache_key(clean_did))?
                    .as_deref()
                    == Some(doc_text)
                    && backend
                        .get_account_meta(&did_doc_meta_key(clean_did))?
                        .and_then(|raw| serde_json::from_str::<WasmDidDocCacheMeta>(&raw).ok())
                        .is_some_and(|m| {
                            m.source == DID_DOC_CACHE_SOURCE
                                && m.atproto_key == current_atproto_key
                                && (0..60_000).contains(&now.saturating_sub(m.fetched_at_ms))
                        });
                if !cache_fresh_and_unchanged {
                    let meta = WasmDidDocCacheMeta {
                        source: DID_DOC_CACHE_SOURCE.to_owned(),
                        fetched_at_ms: now,
                        atproto_key: current_atproto_key.clone(),
                    };
                    let meta_json = serde_json::to_string(&meta).map_err(|e| {
                        MLSError::Internal(format!("serialize DID document cache meta: {e}"))
                    })?;
                    let mut identity_changed = false;
                    db.write_tx(|tx| {
                        let previous = tx
                            .get_account_meta(&did_doc_meta_key(clean_did))?
                            .and_then(|raw| serde_json::from_str::<WasmDidDocCacheMeta>(&raw).ok())
                            .filter(|meta| meta.source == DID_DOC_CACHE_SOURCE)
                            .and_then(|meta| meta.atproto_key);
                        if previous.is_some() && previous != current_atproto_key {
                            tx.put_account_meta(&did_identity_changed_key(clean_did), "1", now)?;
                            identity_changed = true;
                        }
                        tx.put_account_meta(&did_doc_cache_key(clean_did), doc_text, now)?;
                        tx.put_account_meta(&did_doc_meta_key(clean_did), &meta_json, now)
                    })?;
                    if identity_changed {
                        self.notify_platform_change(
                            catbird_mls::client::traits::PlatformChangeEvent::PeerIdentityKeyChanged {
                                peer_did: clean_did.to_owned(),
                            },
                        );
                    }
                }
                return Ok(Some(doc_bytes));
            }
            Ok(out) if (300..400).contains(&out.status) => {
                return Err(MLSError::Cryptography(format!(
                    "DID document fetch for `{clean_did}` was redirected (HTTP {}); redirects are refused",
                    out.status
                )));
            }
            Ok(out) => MLSError::Internal(format!(
                "DID document fetch for `{clean_did}` failed with HTTP {}",
                out.status
            )),
            Err(error) => MLSError::Internal(format!(
                "DID document fetch for `{clean_did}` failed: {error}"
            )),
        };

        if let Some(cached) = self.fresh_cached_did_document(clean_did)? {
            return Ok(Some(cached));
        }
        Err(failure)
    }

    pub(crate) fn fresh_cached_did_document(&self, did: &str) -> Result<Option<Vec<u8>>, MLSError> {
        let clean_did = catbird_mls::client::did_url::bare_did(did);
        let backend = self.require_db_mls()?.backend();
        let cached = backend.get_account_meta(&did_doc_cache_key(clean_did))?;
        let meta = backend.get_account_meta(&did_doc_meta_key(clean_did))?;
        if let (Some(cached), Some(meta)) = (cached, meta) {
            if let Ok(meta) = serde_json::from_str::<WasmDidDocCacheMeta>(&meta) {
                let age = now_ms().saturating_sub(meta.fetched_at_ms);
                if meta.source == DID_DOC_CACHE_SOURCE && (0..=DID_DOC_CACHE_TTL_MS).contains(&age)
                {
                    return Ok(Some(cached.into_bytes()));
                }
            }
        }
        Ok(None)
    }

    pub(crate) fn observe_pds_repo_rev_floor_wasm(
        &self,
        did: &str,
        commit_rev: &str,
        context: &str,
    ) -> Result<(), MLSError> {
        if !catbird_mls::labyrinth::repo_proof::is_valid_tid(commit_rev) {
            return Err(MLSError::Cryptography(format!(
                "invalid ATProto commit rev TID `{commit_rev}` for `{context}`"
            )));
        }
        let db = self.require_db_mls()?;
        let meta_key = format!("pds_repo_rev_floor:{did}");
        if let Some(existing) = db.backend().get_account_meta(&meta_key)? {
            if !catbird_mls::labyrinth::repo_proof::is_valid_tid(&existing) {
                return Err(MLSError::Cryptography(format!(
                    "corrupt pinned repository commit rev floor for `{did}`"
                )));
            }
            if commit_rev < existing.as_str() {
                return Err(MLSError::Cryptography(format!(
                    "PDS repo rev rollback for `{context}`: `{commit_rev}` < `{existing}`"
                )));
            }
            if commit_rev == existing.as_str() {
                return Ok(());
            }
        }
        db.write_tx(|tx| {
            if let Some(existing) = tx.get_account_meta(&meta_key)? {
                if !catbird_mls::labyrinth::repo_proof::is_valid_tid(&existing) {
                    return Err(MLSError::Cryptography(format!(
                        "corrupt pinned repository commit rev floor for `{did}`"
                    )));
                }
                if commit_rev < existing.as_str() {
                    return Err(MLSError::Cryptography(format!(
                        "PDS repo rev rollback for `{context}`: `{commit_rev}` < `{existing}`"
                    )));
                }
                if commit_rev > existing.as_str() {
                    tx.put_account_meta(&meta_key, commit_rev, now_ms())?;
                }
            } else {
                tx.put_account_meta(&meta_key, commit_rev, now_ms())?;
            }
            Ok(())
        })
    }

    async fn verify_pds_record_car_proof_wasm(
        &self,
        pds_endpoint: &str,
        did: &str,
        collection: &str,
        rkey: &str,
        record_entry: &Value,
        atproto_key: &atproto_spaces::tokens::SpaceVerifyingKey,
    ) -> Result<(), MLSError> {
        let expected_uri = format!("at://{did}/{collection}/{rkey}");
        let expected_cid = record_entry["cid"]
            .as_str()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| {
                MLSError::Cryptography(format!("I4 missing record CID for `{expected_uri}`"))
            })?;
        let record_val = record_entry.get("value").ok_or_else(|| {
            MLSError::Cryptography(format!("I4 missing record value for `{expected_uri}`"))
        })?;
        let inline_proof = record_entry.get("proof").and_then(|p| {
            p.as_str()
                .or_else(|| p.get("$bytes").and_then(Value::as_str))
        });
        let max_car_bytes = if matches!(
            collection,
            deletion_authority::DEVICE_RECORD_COLLECTION
                | deletion_authority::DEVICE_REVOCATION_COLLECTION
        ) {
            deletion_authority::MAX_REVOCATION_PROOF_BYTES
        } else {
            catbird_mls::labyrinth::repo_proof::MAX_CAR_ARCHIVE_BYTES
        };
        let car_bytes = if let Some(b64) = inline_proof {
            if b64.len() > max_car_bytes.saturating_mul(2) {
                return Err(MLSError::Cryptography(format!(
                    "I4 inline CAR proof exceeds {max_car_bytes}-byte ceiling for `{expected_uri}`"
                )));
            }
            STANDARD
                .decode(b64)
                .or_else(|_| STANDARD_NO_PAD.decode(b64))
                .map_err(|e| {
                    MLSError::Cryptography(format!(
                        "I4 inline CAR proof base64 decode failed for `{expected_uri}`: {e}"
                    ))
                })?
        } else {
            self.fetch_pds_record_car_wasm(pds_endpoint, did, collection, rkey, max_car_bytes)
                .await
                .map_err(|e| MLSError::Cryptography(format!("I4 {e}")))?
        };
        if car_bytes.is_empty() || car_bytes.len() > max_car_bytes {
            return Err(MLSError::Cryptography(format!(
                "I4 CAR proof for `{expected_uri}` has invalid length {} (limit {max_car_bytes})",
                car_bytes.len()
            )));
        }
        let (_, commit_rev) =
            catbird_mls::labyrinth::repo_proof::verify_car_record_json_match_with_rev(
                &car_bytes,
                did,
                collection,
                rkey,
                Some(expected_cid),
                record_val,
                atproto_key,
            )
            .map_err(|e| {
                MLSError::Cryptography(format!(
                    "I4 CARv1 repo proof failed for `{expected_uri}`: {e}"
                ))
            })?;
        self.observe_pds_repo_rev_floor_wasm(did, &commit_rev, &expected_uri)?;
        Ok(())
    }

    pub(crate) async fn fetch_pds_record_car_wasm(
        &self,
        pds_endpoint: &str,
        did: &str,
        collection: &str,
        rkey: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, MLSError> {
        let proof_url = format!(
            "{}/xrpc/com.atproto.sync.getRecord?did={}&collection={}&rkey={}",
            pds_endpoint.trim_end_matches('/'),
            chat_wire::urlencode_form_component(did),
            chat_wire::urlencode_form_component(collection),
            chat_wire::urlencode_form_component(rkey),
        );
        let out = send_bounded_http_typed(
            self.http.get(&proof_url),
            max_bytes,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| match e {
            BoundedHttpError::BodyTooLarge { .. } => MLSError::Cryptography(format!(
                "sync.getRecord(at://{did}/{collection}/{rkey}) exceeded {max_bytes}-byte ceiling"
            )),
            BoundedHttpError::Redirected { .. } => MLSError::Cryptography(format!(
                "sync.getRecord(at://{did}/{collection}/{rkey}) was redirected; redirects are refused"
            )),
            other => MLSError::Internal(format!(
                "sync.getRecord(at://{did}/{collection}/{rkey}) failed: {other}"
            )),
        })?;
        if !(200..300).contains(&out.status) {
            return Err(MLSError::Cryptography(format!(
                "sync.getRecord(at://{did}/{collection}/{rkey}) failed with HTTP {}",
                out.status
            )));
        }
        let bytes = out.body;
        if bytes.is_empty() || bytes.len() > max_bytes {
            return Err(MLSError::Cryptography(format!(
                "sync.getRecord(at://{did}/{collection}/{rkey}) size {} out of bounds (limit {max_bytes})",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn publish_self_deletion_revocation_wasm(
        &self,
        session_token: &str,
        own_device_id: &str,
        op_hex: &str,
        created_at: chrono::DateTime<chrono::Utc>,
        write_signed_at: chrono::DateTime<chrono::Utc>,
        signer: &SignatureKeyPair,
        signer_pk: &[u8; 32],
    ) -> Result<(), MLSError> {
        let created_at_str = created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let reason = format!(
            "{}{op_hex}",
            deletion_authority::DELETE_ACCOUNT_DATA_REVOCATION_REASON_PREFIX
        );
        let create_body = chat_wire::build_pds_device_revocation_create_record_body_at(
            &self.account_did,
            own_device_id,
            own_device_id,
            &created_at_str,
            signer,
            Some(&reason),
        )?;
        let (status, resp_body) = self
            .pds_post_json(
                session_token,
                "/xrpc/com.atproto.repo.createRecord",
                create_body,
            )
            .await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        if matches!(status, 400 | 409 | 500) {
            let get_path = format!(
                "/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
                chat_wire::urlencode_form_component(&self.account_did),
                chat_wire::urlencode_form_component(
                    deletion_authority::DEVICE_REVOCATION_COLLECTION
                ),
                chat_wire::urlencode_form_component(own_device_id),
            );
            let (get_status, _, bytes) = self.pds_get(session_token, &get_path).await?;
            if get_status == 200 {
                let parsed: Value = serde_json::from_slice(&bytes).map_err(|e| {
                    MLSError::Cryptography(format!(
                        "parse existing PDS deviceRevocation/{own_device_id} getRecord JSON: {e}"
                    ))
                })?;
                if let Some(existing_val) = parsed.get("value") {
                    if deletion_authority::verify_self_deletion_revocation_json(
                        &self.account_did,
                        own_device_id,
                        op_hex,
                        write_signed_at,
                        signer_pk,
                        existing_val,
                    ) {
                        return Ok(());
                    }
                    return Err(MLSError::InvalidState(format!(
                        "EnrollmentPdsRecordConflict:{}/{own_device_id}",
                        deletion_authority::DEVICE_REVOCATION_COLLECTION
                    )));
                }
            }
        }
        Err(MLSError::Internal(format!(
            "POST com.atproto.repo.createRecord deviceRevocation failed with HTTP {status}: {}",
            String::from_utf8_lossy(&resp_body)
        )))
    }

    pub(crate) fn is_pds_repo_tombstone_response(status: u16, body: &[u8]) -> bool {
        if !matches!(status, 400 | 404) {
            return false;
        }
        serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
            .is_some_and(|code| matches!(code.as_str(), "RepoNotFound" | "RepoTakendown"))
    }

    pub(crate) async fn paginate_pds_collection_or_tombstone_wasm(
        &self,
        pds_endpoint: &str,
        did: &str,
        collection: &str,
        allow_404_empty: bool,
    ) -> Result<Option<Vec<Value>>, MLSError> {
        let mut all_records = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = std::collections::BTreeSet::new();
        let base = pds_endpoint.trim_end_matches('/');
        for page_idx in 0..chat_wire::MAX_PDS_LIST_RECORDS_PAGES {
            let mut list_url = format!(
                "{base}/xrpc/com.atproto.repo.listRecords?repo={}&collection={}&limit=100",
                chat_wire::urlencode_form_component(did),
                chat_wire::urlencode_form_component(collection),
            );
            if let Some(ref c) = cursor {
                list_url.push_str(&format!(
                    "&cursor={}",
                    chat_wire::urlencode_form_component(c)
                ));
            }
            let out = send_bounded_http_typed(
                self.http.get(&list_url),
                crate::security_policy::MAX_PDS_LIST_RECORDS_PAGE_BYTES,
                crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
                crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
            )
            .await
            .map_err(|e| match e {
                BoundedHttpError::BodyTooLarge { limit } => MLSError::Cryptography(format!(
                    "I4 PDS listRecords({did}, {collection}) exceeded {limit}-byte page ceiling"
                )),
                BoundedHttpError::Redirected { .. } => MLSError::Cryptography(format!(
                    "I4 PDS listRecords({did}, {collection}) was redirected; redirects are refused"
                )),
                other => MLSError::Internal(format!(
                    "I4 PDS listRecords({did}, {collection}) failed: {other}"
                )),
            })?;
            let status = out.status;
            if status >= 400 {
                let err_body = out.body;
                if page_idx == 0 && Self::is_pds_repo_tombstone_response(status, &err_body) {
                    return Ok(None);
                }
                if page_idx == 0 && allow_404_empty && status == 404 {
                    return Ok(Some(Vec::new()));
                }
                return Err(MLSError::insufficient_permissions(format!(
                    "I4: PDS listRecords({did}, {collection}) returned HTTP {status}"
                )));
            }
            let body = out.body;
            let parsed_list: Value = serde_json::from_slice(&body).map_err(|e| {
                MLSError::Cryptography(format!(
                    "I4 listRecords({did}, {collection}) JSON parse failed: {e}"
                ))
            })?;
            let page_records = parsed_list
                .get("records")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    MLSError::Cryptography(format!(
                        "I4 listRecords({did}, {collection}) missing records array"
                    ))
                })?;
            all_records.extend(page_records.iter().cloned());
            if all_records.len() > chat_wire::MAX_PDS_LIST_RECORDS_ITEMS {
                return Err(MLSError::Cryptography(format!(
                    "I4 PDS listRecords({did}, {collection}) exceeded {} record ceiling",
                    chat_wire::MAX_PDS_LIST_RECORDS_ITEMS
                )));
            }
            match parsed_list
                .get("cursor")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                None => break,
                Some(next) => {
                    if page_records.is_empty() || !seen_cursors.insert(next.to_owned()) {
                        return Err(MLSError::Cryptography(format!(
                            "I4 PDS listRecords({did}, {collection}) repeated/stalled cursor"
                        )));
                    }
                    if page_idx + 1 == chat_wire::MAX_PDS_LIST_RECORDS_PAGES {
                        return Err(MLSError::Cryptography(format!(
                            "I4 PDS listRecords({did}, {collection}) truncated past {} pages",
                            chat_wire::MAX_PDS_LIST_RECORDS_PAGES
                        )));
                    }
                    cursor = Some(next.to_owned());
                }
            }
        }
        Ok(Some(all_records))
    }

    pub(crate) async fn paginate_pds_collection_wasm(
        &self,
        pds_endpoint: &str,
        did: &str,
        collection: &str,
        allow_404_empty: bool,
    ) -> Result<Vec<Value>, MLSError> {
        match self
            .paginate_pds_collection_or_tombstone_wasm(
                pds_endpoint,
                did,
                collection,
                allow_404_empty,
            )
            .await?
        {
            Some(records) => Ok(records),
            None => Err(MLSError::insufficient_permissions(format!(
                "I4: PDS listRecords({did}, {collection}) returned repo tombstone"
            ))),
        }
    }

    async fn fetch_verified_pds_device_entries_or_tombstone_via_pds(
        &self,
        session_token: &str,
        did: &str,
    ) -> Result<(Option<VerifiedPdsDeviceRecords>, bool), MLSError> {
        let require_repo_proof = did != self.account_did;
        let resolved_doc = self
            .resolve_did_document(session_token, did)
            .await?
            .ok_or_else(|| {
                MLSError::Cryptography(format!("I4 missing DID document for `{did}`"))
            })?;
        let parsed_doc = atproto_spaces::did_resolver::DidDocument::parse_json(did, &resolved_doc)
            .map_err(|e| {
                MLSError::Cryptography(format!("I4 malformed DID document for `{did}`: {e}"))
            })?;
        let pds_endpoint = parsed_doc
            .pds_endpoint()
            .map_err(|e| {
                MLSError::Cryptography(format!(
                    "I4 missing PDS service in DID document for `{did}`: {e}"
                ))
            })?
            .to_owned();
        let atproto_key = parsed_doc.atproto_key;
        #[cfg(not(test))]
        if atproto_key.is_none() {
            return Err(MLSError::Cryptography(format!(
                "I4 missing #atproto repository signing key in DID document for `{did}`"
            )));
        }
        let allow_test_fallback = cfg!(test) && atproto_key.is_none();
        let raw_device_records = match self
            .paginate_pds_collection_or_tombstone_wasm(
                &pds_endpoint,
                did,
                "blue.catbird.chat.device",
                false,
            )
            .await?
        {
            Some(records) => records,
            None => return Ok((None, true)),
        };
        let entries = chat_wire::parse_pds_device_entries(did, &raw_device_records);
        if entries.is_empty() {
            return Ok((None, false));
        }
        if require_repo_proof || cfg!(not(test)) || atproto_key.is_some() {
            let Some(ref key) = atproto_key else {
                return Err(MLSError::Cryptography(format!(
                    "I4 missing #atproto repository signing key in DID document for `{did}`"
                )));
            };
            for (device_id, _, record_entry) in &entries {
                self.verify_pds_record_car_proof_wasm(
                    &pds_endpoint,
                    did,
                    "blue.catbird.chat.device",
                    device_id,
                    record_entry,
                    key,
                )
                .await?;
            }
        }
        let mut enrolled_map = BTreeMap::new();
        for (device_id, pk, _) in &entries {
            enrolled_map.insert(device_id.clone(), pk.clone());
        }
        Ok((
            Some(VerifiedPdsDeviceRecords {
                pds_endpoint,
                atproto_key,
                allow_test_fallback,
                entries,
                enrolled_map,
            }),
            false,
        ))
    }

    /// Return the CAR-proof-verified `device_id -> signature_public_key` map for all of this
    /// account's `blue.catbird.chat.device` records on its PDS, including already-revoked devices.
    pub(crate) async fn fetch_verified_own_pds_device_keys(
        &self,
        session_token: &str,
    ) -> Result<BTreeMap<String, Vec<u8>>, MLSError> {
        match self
            .fetch_verified_pds_device_entries_or_tombstone_via_pds(
                session_token,
                &self.account_did,
            )
            .await?
        {
            (Some(verified), _) => Ok(verified.enrolled_map),
            (None, _) => Err(MLSError::Cryptography(format!(
                "I4: zero valid blue.catbird.chat.device records on PDS for `{}`",
                self.account_did
            ))),
        }
    }

    pub(crate) async fn fetch_pds_device_and_revocation_keys_or_tombstone_via_pds(
        &self,
        session_token: &str,
        did: &str,
        persist: bool,
    ) -> Result<(Option<(Vec<(String, Vec<u8>)>, Vec<([u8; 32], u64)>)>, bool), MLSError> {
        let require_repo_proof = did != self.account_did;
        let (verified, tombstoned) = self
            .fetch_verified_pds_device_entries_or_tombstone_via_pds(session_token, did)
            .await?;
        let Some(VerifiedPdsDeviceRecords {
            pds_endpoint,
            atproto_key,
            allow_test_fallback,
            entries,
            enrolled_map,
        }) = verified
        else {
            return Ok((None, tombstoned));
        };
        let raw_revocation_records = self
            .paginate_pds_collection_or_tombstone_wasm(
                &pds_endpoint,
                did,
                "blue.catbird.chat.deviceRevocation",
                !require_repo_proof || allow_test_fallback,
            )
            .await?;
        let Some(raw_revocation_records) = raw_revocation_records else {
            return Ok((None, true));
        };
        let revocation_prefix = format!("at://{did}/blue.catbird.chat.deviceRevocation/");
        let mut revoked_times = BTreeMap::<String, u64>::new();
        for rev_entry in &raw_revocation_records {
            let Some(uri) = rev_entry.get("uri").and_then(Value::as_str) else {
                continue;
            };
            let Some(rkey) = uri
                .strip_prefix(&revocation_prefix)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains('/'))
            else {
                continue;
            };
            let Some(record_val) = rev_entry.get("value") else {
                return Err(MLSError::Cryptography(format!(
                    "I4 missing value on `{uri}`"
                )));
            };
            let repo_proven = require_repo_proof || cfg!(not(test)) || atproto_key.is_some();
            if repo_proven {
                let Some(ref key) = atproto_key else {
                    return Err(MLSError::Cryptography(format!(
                        "I4 missing #atproto key for `{did}`"
                    )));
                };
                self.verify_pds_record_car_proof_wasm(
                    &pds_endpoint,
                    did,
                    "blue.catbird.chat.deviceRevocation",
                    rkey,
                    rev_entry,
                    key,
                )
                .await?;
            }
            let target_id = chat_wire::verify_pds_device_revocation_record(
                did,
                rkey,
                record_val,
                &enrolled_map,
            )?;
            let parsed_revoked_ms = record_val["createdAt"]
                .as_str()
                .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                .map(|value| value.timestamp_millis());
            if repo_proven {
                let revoked_at_ms = parsed_revoked_ms.ok_or_else(|| {
                    MLSError::Cryptography("I4 verified revocation has invalid createdAt".into())
                })?;
                let self_op_id = record_val["actorDeviceId"]
                    .as_str()
                    .filter(|actor| *actor == target_id.as_str())
                    .and_then(|_| record_val["reason"].as_str())
                    .and_then(|r| {
                        r.strip_prefix(
                            deletion_authority::DELETE_ACCOUNT_DATA_REVOCATION_REASON_PREFIX,
                        )
                    })
                    .filter(|op| {
                        op.len() == 32
                            && op
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    });
                let key = deletion_authority::verified_device_revocation_key(did, &target_id);
                let self_op_key =
                    deletion_authority::verified_device_revocation_self_op_key(did, &target_id);
                let ts = now_ms();
                self.require_db_mls()?.write_tx(|tx| {
                    let old_earliest = tx
                        .get_account_meta(&key)?
                        .and_then(|raw| raw.parse::<i64>().ok());
                    let existing_self_op = tx.get_account_meta(&self_op_key)?;
                    let earliest = old_earliest.map_or(revoked_at_ms, |old| old.min(revoked_at_ms));
                    tx.put_account_meta(&key, &earliest.to_string(), ts)?;
                    if let Some(op) = self_op_id {
                        let should_store = old_earliest.is_none()
                            || old_earliest.is_some_and(|old| revoked_at_ms < old)
                            || (old_earliest == Some(revoked_at_ms)
                                && existing_self_op.as_deref() == Some(op));
                        if should_store {
                            tx.put_account_meta(&self_op_key, op, ts)?;
                        }
                    } else if old_earliest.is_none_or(|old| revoked_at_ms <= old) {
                        tx.delete_account_meta(&self_op_key)?;
                    }
                    Ok(())
                })?;
            }
            let raw_at_u64 = parsed_revoked_ms
                .and_then(|ms| u64::try_from(ms.max(1)).ok())
                .unwrap_or(1);
            let archive_bound_u64 = if deletion_authority::is_valid_self_deletion_revocation_record(
                record_val, &target_id,
            ) {
                deletion_authority::self_deletion_archive_revocation_bound_ms(raw_at_u64)
            } else {
                raw_at_u64
            };
            revoked_times
                .entry(target_id)
                .and_modify(|prev| *prev = (*prev).min(archive_bound_u64))
                .or_insert(archive_bound_u64);
        }
        let mut pairs = Vec::new();
        let mut revoked_pairs = Vec::new();
        for (device_id, pk, _) in entries {
            if let Some(&at_ms) = revoked_times.get(&device_id) {
                if let Ok(key) = <[u8; 32]>::try_from(pk.as_slice()) {
                    revoked_pairs.push((key, at_ms));
                }
            } else {
                pairs.push((device_id, pk));
            }
        }
        if pairs.is_empty() {
            self.pds_device_key_cache.borrow_mut().remove(did);
        } else {
            let mut cache = self.pds_device_key_cache.borrow_mut();
            if cache.len() >= 256 && !cache.contains_key(did) {
                cache.clear();
            }
            cache.insert(
                did.to_owned(),
                crate::wasm_client::CachedPdsDeviceKeys {
                    pairs: pairs.clone(),
                    verified_at_ms: now_ms(),
                },
            );
        }
        if persist && !pairs.is_empty() {
            let cached_json = serde_json::to_string(
                &pairs
                    .iter()
                    .map(|(dev_id, pk)| {
                        json!({
                            "did": did,
                            "deviceId": dev_id,
                            "signaturePublicKey": STANDARD.encode(pk),
                        })
                    })
                    .collect::<Vec<_>>(),
            )
            .map_err(|e| MLSError::Internal(e.to_string()))?;
            self.require_db_mls()?.write_tx(|tx| {
                tx.put_account_meta(
                    &format!("authorized_device_keys:{did}"),
                    &cached_json,
                    now_ms(),
                )
            })?;
        }
        Ok((Some((pairs, revoked_pairs)), false))
    }

    async fn fetch_pds_device_and_revocation_keys_via_pds(
        &self,
        session_token: &str,
        did: &str,
        persist: bool,
    ) -> Result<(Vec<(String, Vec<u8>)>, Vec<([u8; 32], u64)>), MLSError> {
        match self
            .fetch_pds_device_and_revocation_keys_or_tombstone_via_pds(session_token, did, persist)
            .await
        {
            Ok((Some(found), _)) => Ok(found),
            Ok((None, _)) => {
                self.pds_device_key_cache.borrow_mut().remove(did);
                Err(MLSError::insufficient_permissions(format!(
                    "I4: zero valid blue.catbird.chat.device records on PDS for `{did}`"
                )))
            }
            Err(err) => {
                self.pds_device_key_cache.borrow_mut().remove(did);
                Err(err)
            }
        }
    }

    async fn fetch_peer_device_keys_via_pds(
        &self,
        session_token: &str,
        did: &str,
        persist: bool,
    ) -> Result<Vec<(String, Vec<u8>)>, MLSError> {
        let (pairs, _) = self
            .fetch_pds_device_and_revocation_keys_via_pds(session_token, did, persist)
            .await?;
        if pairs.is_empty() {
            return Err(MLSError::insufficient_permissions(format!(
                "I4: all blue.catbird.chat.device records on PDS for `{did}` are revoked"
            )));
        }
        Ok(pairs)
    }

    pub(crate) async fn fetch_verified_peer_pds_devices_and_revoked(
        &self,
        session_token: &str,
        did: &str,
    ) -> Result<(Vec<(String, Vec<u8>)>, Vec<([u8; 32], u64)>), MLSError> {
        self.fetch_pds_device_and_revocation_keys_via_pds(session_token, did, true)
            .await
    }

    pub(crate) async fn verify_peer_device_keys_via_pds(
        &self,
        session_token: &str,
        did: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, MLSError> {
        self.fetch_peer_device_keys_via_pds(session_token, did, true)
            .await
    }

    async fn read_proven_declaration(
        &self,
        session_token: &str,
        did: &str,
    ) -> Result<(Option<String>, String), DeclarationReadError> {
        let doc_bytes = self
            .resolve_did_document(session_token, did)
            .await
            .map_err(DeclarationReadError::Invalid)?
            .ok_or_else(|| {
                DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                    "no DID document for `{did}`"
                )))
            })?;
        let doc = atproto_spaces::did_resolver::DidDocument::parse_json(did, &doc_bytes).map_err(
            |e| {
                DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                    "malformed DID document for `{did}`: {e}"
                )))
            },
        )?;
        let pds = doc
            .pds_endpoint()
            .map_err(|e| {
                DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                    "no PDS service in the DID document of `{did}`: {e}"
                )))
            })?
            .to_owned();
        let atproto_key = doc.atproto_key.ok_or_else(|| {
            DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                "no #atproto repository signing key in the DID document of `{did}`"
            )))
        })?;
        let url = format!(
            "{}/xrpc/com.atproto.sync.getRecord?did={}&collection={DECLARATION_COLLECTION}&rkey={DECLARATION_RKEY}",
            pds.trim_end_matches('/'),
            chat_wire::urlencode_form_component(did),
        );
        // Public proof read on the account's independently resolved PDS: never attach a bearer.
        let out = send_bounded_http_typed(
            self.http.get(&url),
            deletion_authority::MAX_REVOCATION_PROOF_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| match e {
            BoundedHttpError::BodyTooLarge { limit } => {
                DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                    "chat.declaration sync.getRecord for `{did}` exceeded {limit}-byte ceiling"
                )))
            }
            BoundedHttpError::Redirected { .. } => {
                DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                    "chat.declaration sync.getRecord for `{did}` was redirected; redirects are refused"
                )))
            }
            other => DeclarationReadError::Unreachable(MLSError::Internal(format!(
                "chat.declaration sync.getRecord for `{did}` failed: {other}"
            ))),
        })?;
        let status = out.status;
        if status >= 500 || matches!(status, 408 | 429) {
            return Err(DeclarationReadError::Unreachable(MLSError::Internal(
                format!("chat.declaration sync.getRecord for `{did}` failed with HTTP {status}"),
            )));
        }
        if status != 200 {
            return Err(DeclarationReadError::Invalid(MLSError::Cryptography(
                format!(
                    "chat.declaration sync.getRecord for `{did}` returned HTTP {status} without a proof"
                ),
            )));
        }
        let body = out.body;
        let (proved, rev) = catbird_mls::labyrinth::repo_proof::verify_car_record_proof_with_rev(
            &body,
            did,
            DECLARATION_COLLECTION,
            DECLARATION_RKEY,
            &atproto_key,
        )
        .map_err(|e| {
            DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                "chat.declaration proof for `{did}`: {e}"
            )))
        })?;
        self.observe_pds_repo_rev_floor_wasm(did, &rev, &format!("chat.declaration for `{did}`"))
            .map_err(DeclarationReadError::Invalid)?;
        let declared = proved
            .map(|(_, record)| declared_delivery_service(&record))
            .transpose()
            .map_err(DeclarationReadError::Invalid)?;
        Ok((declared, rev))
    }

    pub(crate) async fn resolve_peer_home_ds_did(
        &self,
        session_token: &str,
        did: &str,
    ) -> Result<Option<String>, MLSError> {
        let did = catbird_mls::client::did_url::bare_did(did);
        let cache_key = format!("declaration_proven:{did}");
        match self.read_proven_declaration(session_token, did).await {
            Ok((delivery_service, rev)) => {
                let proven = WasmProvenDeclaration {
                    delivery_service: delivery_service.clone(),
                    rev,
                    proven_at_ms: now_ms(),
                };
                let encoded = serde_json::to_string(&proven)
                    .map_err(|e| MLSError::Internal(format!("encode proven declaration: {e}")))?;
                self.require_db_mls()?.write_tx(|tx| {
                    tx.put_account_meta(&cache_key, &encoded, proven.proven_at_ms)
                })?;
                Ok(delivery_service)
            }
            Err(DeclarationReadError::Invalid(error)) => Err(error),
            Err(DeclarationReadError::Unreachable(error)) => {
                let backend = self.require_db_mls()?.backend();
                let cached = backend.get_account_meta(&cache_key)?;
                let changed = backend.get_account_meta(&did_identity_changed_key(did))?;
                if changed.is_some() {
                    return Err(MLSError::Cryptography(format!(
                        "chat.declaration last-proven answer predates the repository identity change for `{did}`"
                    )));
                }
                let Some(proven) =
                    cached.and_then(|raw| serde_json::from_str::<WasmProvenDeclaration>(&raw).ok())
                else {
                    return Err(error);
                };
                self.observe_pds_repo_rev_floor_wasm(
                    did,
                    &proven.rev,
                    &format!("cached chat.declaration for `{did}`"),
                )?;
                Ok(proven.delivery_service)
            }
        }
    }

    async fn resolve_direct_request_coordinator(
        &self,
        session_token: &str,
        actor_did: &str,
        recipient_did: &str,
    ) -> Result<String, MLSError> {
        if actor_did == recipient_did {
            return Err(MLSError::Cryptography(
                "C33 participants must be distinct".into(),
            ));
        }
        let actor_home = self
            .resolve_peer_home_ds_did(session_token, actor_did)
            .await?
            .ok_or_else(|| MLSError::Cryptography("C33 actor home DS unavailable".into()))?;
        let recipient_home = self
            .resolve_peer_home_ds_did(session_token, recipient_did)
            .await?
            .ok_or_else(|| MLSError::Cryptography("C33 recipient home DS unavailable".into()))?;
        dr_transcript::derive_deterministic_coordinator(&actor_home, &recipient_home)
            .map_err(|e| MLSError::Cryptography(format!("C33 coordinator: {e}")))
    }

    async fn resolve_sequencer_receipt_key_sec1(
        &self,
        session_token: &str,
        sequencer_did: &str,
        kid_hint: &str,
        persist: bool,
    ) -> Result<Vec<u8>, MLSError> {
        let clean_did = sequencer_did.split('#').next().unwrap_or(sequencer_did);
        let cache_key = format!("receipt_pub_sec1_b64:{clean_did}:{kid_hint}");
        let db = self.require_db_mls()?;
        if let Some(cached_b64) = db.backend().get_account_meta(&cache_key)? {
            if let Ok(sec1) = STANDARD.decode(cached_b64.trim()) {
                if !sec1.is_empty() {
                    return Ok(sec1);
                }
            }
        }
        let doc_bytes = self
            .resolve_did_document(session_token, clean_did)
            .await?
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "I13: unable to resolve DID document for `{clean_did}`"
                ))
            })?;
        let sec1 = chat_wire::decode_p256_sec1_from_did_doc(&doc_bytes, clean_did, kid_hint)?;
        if persist {
            db.write_tx(|tx| tx.put_account_meta(&cache_key, &STANDARD.encode(&sec1), now_ms()))?;
        }
        Ok(sec1)
    }

    pub(crate) async fn fetch_sequencer_receipt_key_sec1(
        &self,
        session_token: &str,
        sequencer_did: &str,
        kid_hint: &str,
    ) -> Result<Vec<u8>, MLSError> {
        self.resolve_sequencer_receipt_key_sec1(session_token, sequencer_did, kid_hint, true)
            .await
    }

    pub(crate) fn load_or_build_conversation_coords(
        &self,
        conversation_id: &str,
    ) -> Result<Value, MLSError> {
        let db = self.require_db_mls()?;
        if let Some(raw) = db
            .backend()
            .get_account_meta(&format!("conversation_coords:{conversation_id}"))?
        {
            let parsed: Value =
                serde_json::from_str(&raw).map_err(|e| MLSError::Internal(e.to_string()))?;
            return chat_wire::canonicalize_wire_coordinate(&parsed, Some(conversation_id));
        }
        let convo = db
            .backend()
            .get_conversation(conversation_id)?
            .ok_or_else(|| MLSError::group_not_found(format!("missing {conversation_id}")))?;
        let provider = db.openmls_provider()?;
        let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
            .ok_or_else(|| MLSError::group_not_found("missing MlsGroup"))?;
        let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
        Ok(json!({
            "conversationId": conversation_id,
            "generation": convo.generation,
            "stateVersion": 0,
            "groupId": { "$bytes": STANDARD.encode(&convo.group_id) },
            "epoch": group.epoch().as_u64(),
            "groupContextHash": { "$bytes": STANDARD.encode(gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
            "lifecycle": "active",
        }))
    }

    pub(crate) async fn accept_direct_request_impl(
        &self,
        request_id: &str,
    ) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        let ts = now_ms();
        let req_opt = db
            .backend()
            .list_requests(None)?
            .into_iter()
            .find(|r| r.request_id == request_id || r.conversation_id == request_id);
        if req_opt
            .as_ref()
            .is_some_and(|r| r.consent == C33_OPENING_UNAVAILABLE)
        {
            // No signed opening survives to accept against: terminal, never re-requested.
            return Err(MLSError::InvalidState("OpeningUnavailable".into()));
        }

        if let (Some((session_token, canonical_dev_id)), Some(req)) =
            (self.live_session(), req_opt.as_ref())
        {
            if let Some(pub_str) = db
                .backend()
                .get_account_meta(&format!("c33_publication_json:{}", req.conversation_id))?
            {
                let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
                let pub_val: Value = serde_json::from_str(&pub_str)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let p_body = pub_val.get("body").unwrap_or(&pub_val);
                let prior = p_body["next"].clone();
                let prior_sv = prior["stateVersion"].as_u64().unwrap_or(1);
                let mut next = prior.clone();
                next["stateVersion"] = json!(prior_sv + 1);
                let transition = uuid::Uuid::new_v4().to_string();
                let accept_body = json!({
                    "$type": "blue.catbird.chat.defs#directRequestAcceptanceBody",
                    "signatureDomain": "CATBIRD-DIRECT-REQUEST-ACCEPT\0",
                    "protocolVersion": "2",
                    "actorDid": self.account_did,
                    "actorDeviceId": canonical_dev_id,
                    "keyId": URL_SAFE_NO_PAD.encode(Sha256::digest(signer.public())),
                    "authGeneration": auth_gen,
                    "requestId": p_body["requestId"],
                    "transitionId": transition,
                    "prior": prior,
                    "next": next,
                    "invitationProvenance": {
                        "invitationTransitionId": p_body["requestId"],
                        "invitedByDid": p_body["actorDid"],
                        "invitedByDeviceId": p_body["actorDeviceId"],
                    },
                    "idempotencyKey": transition,
                    "signedAt": chat_wire::now_rfc3339_millis(),
                });
                let wrapper_bytes = chat_wire::sign_direct_request_wrapper(
                    DirectRequestKind::Accept,
                    accept_body,
                    &signer,
                )?;
                let mut wire = b"{\"directRequest\":".to_vec();
                wire.extend_from_slice(&wrapper_bytes);
                wire.push(b'}');
                let resp_bytes = self
                    .ds_post_json(&session_token, "blue.catbird.chat.acceptConversation", wire)
                    .await?;
                // The cursor moves only over a verified entry, and only when it is the next one.
                let (accepted_seq, next_coords) = self
                    .verify_direct_request_acceptance(
                        &session_token,
                        &req.conversation_id,
                        &resp_bytes,
                        signer.public(),
                        p_body,
                    )
                    .await?;
                let coords_str = serde_json::to_string(&next_coords)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                db.write_tx(|tx| {
                    if let Some(mut c) = tx.get_conversation(&req.conversation_id)? {
                        if accepted_seq == c.last_seq.saturating_add(1) {
                            c.last_seq = accepted_seq;
                        }
                        c.updated_at_ms = ts;
                        tx.upsert_conversation(&c)?;
                    }
                    tx.put_account_meta(
                        &format!("conversation_coords:{}", req.conversation_id),
                        &coords_str,
                        ts,
                    )?;
                    if let Some(mut roster) = stored_roster(tx, &req.conversation_id)? {
                        if let Some(obj) = roster.as_object_mut() {
                            obj.insert(
                                self.account_did.clone(),
                                json!({ "role": "admin", "status": "active" }),
                            );
                        }
                        store_roster(tx, &req.conversation_id, &roster, ts)?;
                    }
                    Ok(())
                })?;
                self.archive_accepted_opening_messages(&req.conversation_id)
                    .await?;
            }
        }

        db.write_tx(|tx| {
            let mut rows = tx.list_requests(None)?;
            if let Some(req) = rows
                .iter_mut()
                .find(|r| r.request_id == request_id || r.conversation_id == request_id)
            {
                req.consent = "accepted".to_string();
                req.updated_at_ms = ts;
                tx.upsert_request(req)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// The `acceptConversation` answer's legacy `acceptanceProof`, verified
    /// ([`Self::verify_acceptance_proof`]) over this device's signed acceptance of
    /// `publication`'s request, plus the entry's outer `I13` receipt. Returns that entry's seq
    /// and the actor-signed successor coordinates.
    async fn verify_direct_request_acceptance(
        &self,
        session_token: &str,
        conversation_id: &str,
        response: &[u8],
        own_signature_key: &[u8],
        publication: &Value,
    ) -> Result<(i64, Value), MLSError> {
        let response: Value = serde_json::from_slice(response)?;
        let proof = response
            .get("acceptanceProof")
            .ok_or_else(|| acceptance_refused("missing acceptanceProof"))?;
        let mut legacy_proof = proof.clone();
        legacy_proof
            .get_mut("entry")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| acceptance_refused("entry is not an object"))?
            .remove("sequencerReceipt");
        let sequencer_did = self
            .require_db_mls()?
            .backend()
            .get_conversation(conversation_id)?
            .ok_or_else(|| MLSError::group_not_found(conversation_id))?
            .sequencer_did;
        let verified = self
            .verify_acceptance_proof(
                session_token,
                &sequencer_did,
                &legacy_proof,
                own_signature_key,
            )
            .await?;
        let accepted = &verified["entry"]["signedRequest"]["body"];
        if accepted["requestId"] != publication["requestId"]
            || accepted["prior"] != publication["next"]
        {
            return Err(acceptance_refused("proof is for another request"));
        }
        let request_digest: [u8; 32] =
            chat_wire::json_bytes(&verified["receipt"]["body"]["acceptanceDigest"])?
                .try_into()
                .map_err(|_| acceptance_refused("acceptance digest length"))?;
        self.verify_control_entry_receipt(
            session_token,
            &sequencer_did,
            conversation_id,
            &proof["entry"],
            accepted,
            &request_digest,
        )
        .await?;
        let seq = verified["entry"]["seq"]
            .as_i64()
            .ok_or_else(|| acceptance_refused("entry seq"))?;
        let next =
            chat_wire::canonicalize_wire_coordinate(&accepted["next"], Some(conversation_id))?;
        Ok((seq, next))
    }

    /// Legacy `proof` (`{entry, receipt}`) verified: the conversation coordinator's
    /// acceptance-commit receipt, under the method its `keyId` names, over the exact sequenced
    /// entry carrying an acceptance signed under `accepter_key`. The Task 5 outer I13 extension
    /// must be detached by the caller and verified separately.
    async fn verify_acceptance_proof(
        &self,
        session_token: &str,
        authority: &str,
        proof: &Value,
        accepter_key: &[u8],
    ) -> Result<Value, MLSError> {
        let document = self
            .resolve_did_document(session_token, authority)
            .await?
            .ok_or_else(|| acceptance_refused("coordinator document unavailable"))?;
        let method = proof
            .pointer("/receipt/body/keyId")
            .and_then(Value::as_str)
            .ok_or_else(|| acceptance_refused("receipt keyId"))?;
        let key = dr_transcript::resolve_direct_request_receipt_key_for_authority(
            authority, &document, method,
        )
        .map_err(acceptance_refused)?;
        dr_transcript::verify_received_direct_request_acceptance_proof_for_authority(
            authority,
            &serde_json::to_vec(proof)?,
            &key,
            accepter_key,
        )
        .map_err(acceptance_refused)
    }

    /// Contract A: a `directRequestAcceptanceEntry` met in sync, verified before any effect. It
    /// must be exactly that entry for `cid` at `entry_seq`; its signer a current leaf of the
    /// local group ([`Self::control_signer_key`]); its acceptance signed under that leaf's key
    /// for this conversation, changing only `stateVersion`, by the local request's recipient for
    /// that request; and its mandatory outer `sequencerReceipt` a Task 5 I13 control receipt over
    /// that actor digest, sequence and successor coordinate. Returns the verified successor.
    #[allow(clippy::too_many_arguments)]
    async fn verify_synced_direct_request_acceptance(
        &self,
        session_token: &str,
        cid: &str,
        entry: &Value,
        entry_seq: i64,
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Value, MLSError> {
        let mut presented = entry.clone();
        let fields = presented
            .as_object_mut()
            .ok_or_else(|| acceptance_refused("entry is not an object"))?;
        // The outer Task 5 I13 extension is not part of the actor-signed closed projection.
        fields.remove("sequencerReceipt");
        if fields.remove("$type")
            != Some(json!("blue.catbird.chat.defs#directRequestAcceptanceEntry"))
        {
            return Err(acceptance_refused("not a directRequestAcceptanceEntry"));
        }
        let presented = dr_transcript::normalize_read_presentation(
            &serde_json::to_vec(&presented)?,
            "directRequestAcceptanceEntry",
            false,
        )
        .map_err(acceptance_refused)?;
        if presented["conversationId"] != cid || presented["seq"] != entry_seq {
            return Err(acceptance_refused(
                "entry is for another conversation or seq",
            ));
        }
        let signed = &presented["signedRequest"];
        let key = self.control_signer_key(
            cid,
            signed["body"]["actorDid"].as_str(),
            signed["body"]["actorDeviceId"].as_str(),
            peer_map,
            canonical_dev_id,
            signer,
        )?;
        let acceptance = dr_transcript::verify_signed_request(
            DirectRequestKind::Accept,
            &serde_json::to_vec(signed)?,
            &key,
        )
        .map_err(acceptance_refused)?;
        let request_digest = *acceptance.request_digest();
        let body = acceptance.body();
        let mut next = body["prior"].clone();
        next["stateVersion"] = body["prior"]["stateVersion"]
            .as_u64()
            .and_then(|version| version.checked_add(1))
            .into();
        if body["prior"]["conversationId"] != cid || body["next"] != next {
            return Err(acceptance_refused(
                "not this conversation's next policy version",
            ));
        }
        let db = self.require_db_mls()?;
        let backend = db.backend();
        let conversation_kind =
            backend.get_account_meta(&crate::security_policy::conversation_kind_key(cid))?;
        let roster = stored_roster(backend, cid)?;
        let requests = backend.list_requests(None)?;
        let request = requests.iter().find(|r| r.conversation_id == cid);
        crate::security_policy::validate_synced_direct_request_acceptance_target(
            cid,
            conversation_kind.as_deref(),
            roster.as_ref(),
            request.map(
                |r| crate::security_policy::DirectRequestAcceptanceRecordView {
                    request_id: r.request_id.as_str(),
                    conversation_id: r.conversation_id.as_str(),
                    recipient_did: r.recipient_did.as_str(),
                    consent: r.consent.as_str(),
                },
            ),
            body["actorDid"].as_str(),
            body["requestId"].as_str(),
        )
        .map_err(acceptance_refused)?;
        let sequencer_did = self
            .require_db_mls()?
            .backend()
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::group_not_found(cid))?
            .sequencer_did;
        self.verify_control_entry_receipt(
            session_token,
            &sequencer_did,
            cid,
            entry,
            body,
            &request_digest,
        )
        .await?;
        chat_wire::canonicalize_wire_coordinate(&next, Some(cid))
    }

    /// `cid`'s local MLS group, the authority control entries verify against. A missing
    /// conversation or group is an error.
    fn control_group(&self, cid: &str) -> Result<MlsGroup, MLSError> {
        let db = self.require_db_mls()?;
        let convo = db.backend().get_conversation(cid)?.ok_or_else(|| {
            MLSError::Cryptography("control entry has no local conversation".into())
        })?;
        let provider = db.openmls_provider()?;
        MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
            .map_err(|e| MLSError::Internal(format!("load control authority: {e:?}")))?
            .ok_or_else(|| MLSError::Cryptography("control entry has no active MLS group".into()))
    }

    /// Whether `did` holds a current leaf of `cid`'s local MLS group.
    fn is_member_did(&self, cid: &str, did: &str) -> Result<bool, MLSError> {
        Ok(self.control_group(cid)?.members().any(|member| {
            chat_wire::parse_scoped_credential_did_device(member.credential.serialized_content())
                .is_ok_and(|(leaf_did, _)| leaf_did == did)
        }))
    }

    /// The key of the current leaf of `cid`'s local MLS group that `actor_did`/`actor_dev` name,
    /// when it is that device's PDS-authorized key or this device's own: the membership rule of
    /// native `verify_participant_control_body`. A missing conversation or group is an error.
    fn control_signer_key(
        &self,
        cid: &str,
        actor_did: Option<&str>,
        actor_dev: Option<&str>,
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Vec<u8>, MLSError> {
        for member in self.control_group(cid)?.members() {
            let (did, device) = chat_wire::parse_scoped_credential_did_device(
                member.credential.serialized_content(),
            )?;
            if actor_did != Some(did.as_str()) || actor_dev != Some(device.as_str()) {
                continue;
            }
            let key = member.signature_key.as_slice();
            let own =
                did == self.account_did && device == canonical_dev_id && key == signer.public();
            if own
                || peer_map.get(&did).is_some_and(|keys| {
                    keys.iter()
                        .any(|(id, authorized)| *id == device && authorized.as_slice() == key)
                })
            {
                return Ok(key.to_vec());
            }
        }
        Err(MLSError::Cryptography(
            "I4: control entry signer is not an authorized active participant device".into(),
        ))
    }

    pub(crate) async fn archive_accepted_opening_messages(
        &self,
        conversation_id: &str,
    ) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        let ts = now_ms();
        let enqueued = db.write_tx(|tx| {
            let key = format!("c33_pending_opening:{conversation_id}");
            let Some(staged_str) = tx.get_account_meta(&key)? else {
                return Ok(false);
            };
            if staged_str.is_empty() || staged_str == "archived" {
                return Ok(false);
            }
            let staged: QueuedLabyrinthArchivePayload = serde_json::from_str(&staged_str)
                .map_err(|e| MLSError::Internal(format!("parse c33_pending_opening: {e}")))?;
            if let Some(marker) = tx.applied_deletion_marker(conversation_id, &staged.sender_did)? {
                let (seq, issued) = crate::sqlite_conn::archive_frame_position(&staged)?;
                if marker.covers(seq, Some(issued)) {
                    tx.purge_covered_account_data(conversation_id, &staged.sender_did, &marker)?;
                    return Ok(false);
                }
            }
            wasm_archive_policy::enqueue(tx, &staged)?;
            tx.put_account_meta(&key, "archived", ts)?;
            let mut reqs = tx.list_requests(None)?;
            for r in &mut reqs {
                if r.conversation_id == conversation_id {
                    r.first_message_archived = true;
                    r.updated_at_ms = ts;
                    tx.upsert_request(r)?;
                }
            }
            Ok(true)
        })?;
        let _ = enqueued;
        Ok(())
    }

    pub(crate) async fn decline_direct_request_impl(
        &self,
        request_id: &str,
    ) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        let ts = now_ms();
        let req_opt = db
            .backend()
            .list_requests(None)?
            .into_iter()
            .find(|r| r.request_id == request_id || r.conversation_id == request_id);

        if let (Some((session_token, canonical_dev_id)), Some(req)) =
            (self.live_session(), req_opt.as_ref())
        {
            // Journaled before HTTP: a lost answer is replayed byte for byte by the next sync.
            let _ = self
                .close_conversation_live(
                    &session_token,
                    &canonical_dev_id,
                    &req.conversation_id,
                    "direct",
                )
                .await;
        }

        db.write_tx(|tx| {
            let mut rows = tx.list_requests(None)?;
            if let Some(req) = rows
                .iter_mut()
                .find(|r| r.request_id == request_id || r.conversation_id == request_id)
            {
                req.consent = "declined".to_string();
                req.updated_at_ms = ts;
                tx.upsert_request(req)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub(crate) fn min_unflushed_labyrinth_queue_seq(
        &self,
        cid: &str,
    ) -> Result<Option<i64>, MLSError> {
        if !self.is_auto_labyrinth_flush_enabled()? {
            return Ok(None);
        }
        let backend = self.require_db_mls()?.backend();
        let mut min_seq = backend.min_labyrinth_queue_seq(cid)?;
        if let Some(floor) = backend
            .get_account_meta(&crate::security_policy::unflushed_witness_floor_key(cid))?
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|s| *s >= 1)
        {
            min_seq = Some(min_seq.map_or(floor, |cur| cur.min(floor)));
        }
        Ok(min_seq)
    }

    /// Compute `(safe_seq, generation)` eligible for `acknowledgeEntries` or WP-3 piggybacked
    /// `sendMessage.acknowledge`, clamping strictly below any unflushed `labyrinth_queue` item
    /// (`I14`: never authorize `mls-ds` ciphertext pruning before Spaces archive upload succeeds).
    pub(crate) fn clamp_ack_up_to_for_archive_durability(
        &self,
        conversation_id: &str,
        requested_up_to: i64,
        clamp_to_convo_last_seq: bool,
    ) -> Result<Option<(i64, i64)>, MLSError> {
        let cid = conversation_id.trim();
        if cid.is_empty() || requested_up_to < 1 {
            return Ok(None);
        }
        if self.is_conversation_closed(cid)? {
            return Ok(None);
        }
        let db = self.require_db_mls()?;
        let meta_key = format!("acked_seq:{cid}");
        let prev = db
            .backend()
            .get_account_meta(&meta_key)?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let convo_opt = db.backend().get_conversation(cid)?;
        let mut safe_seq = if clamp_to_convo_last_seq {
            let Some(ref convo) = convo_opt else {
                return Ok(None);
            };
            requested_up_to.min(convo.last_seq)
        } else {
            requested_up_to
        };
        if safe_seq < 1 || safe_seq <= prev {
            return Ok(None);
        }
        if let Some(min_q_seq) = self.min_unflushed_labyrinth_queue_seq(cid)? {
            safe_seq = safe_seq.min(min_q_seq - 1);
        }
        if safe_seq < 1 || safe_seq <= prev {
            return Ok(None);
        }
        let generation = convo_opt.map(|c| c.generation.max(0)).unwrap_or(0);
        Ok(Some((safe_seq, generation)))
    }

    pub(crate) async fn acknowledge_entries_up_to_impl(
        &self,
        conversation_id: &str,
        up_to_seq: i64,
    ) -> Result<(), MLSError> {
        let cid = conversation_id.trim();
        let Some((safe_seq, generation)) =
            self.clamp_ack_up_to_for_archive_durability(cid, up_to_seq, false)?
        else {
            return Ok(());
        };
        let db = self.require_db_mls()?;
        let meta_key = format!("acked_seq:{cid}");
        if let Some((session_token, canonical_dev_id)) = self.live_session() {
            if uuid::Uuid::parse_str(cid)
                .ok()
                .filter(|u| u.get_version_num() == 4)
                .is_some()
            {
                let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
                let ack_bytes = chat_wire::build_acknowledge_entries_request(
                    cid,
                    generation,
                    &canonical_dev_id,
                    auth_gen,
                    safe_seq,
                    &signer,
                )?;
                self.ds_post_json(
                    &session_token,
                    "blue.catbird.chat.acknowledgeEntries",
                    ack_bytes,
                )
                .await?;
            }
        }
        let ts = now_ms();
        db.write_tx(|tx| {
            let current = tx
                .get_account_meta(&meta_key)?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let next_wm = current.max(safe_seq);
            tx.put_account_meta(&meta_key, &next_wm.to_string(), ts)
        })?;
        Ok(())
    }

    /// Reconcile conversations, `C33` direct requests, pending `Welcome`s, ordered `getEntries`
    /// deltas and leaf-recovery work from the home `mls-ds` (`Spec §6.3`).
    ///
    /// Every conversation-scoped step is isolated: a conversation that fails stops at its failing
    /// step, its cursor and acknowledgement still below a failing entry, and every other
    /// conversation still syncs. The failures are returned together as
    /// [`MLSError::SyncIncomplete`], never dropped; an inventory quota refusal still permits
    /// signed reads for locally joined device leaves. Other account-level read failures stop the pass.
    pub(crate) async fn sync_impl(&self) -> Result<u32, MLSError> {
        self.sync_tracking_inventory(&std::cell::Cell::new(false))
            .await
    }

    pub(crate) async fn sync_tracking_inventory(
        &self,
        inventory_read: &std::cell::Cell<bool>,
    ) -> Result<u32, MLSError> {
        let Some((session_token, canonical_dev_id)) = self.live_session() else {
            return Ok(0);
        };
        // Explicit sync re-verifies PDS device keys fresh (`acf_314eb14b`).
        self.pds_device_key_cache.borrow_mut().clear();
        if let Err(error) = self.retry_pending_wasm_archive_on_sync().await {
            tracing::warn!(
                %error,
                "ordinary sync could not refresh a durably pending archive lifecycle"
            );
        }
        // A pending creation never poisons the account's sync: its failure joins the rest.
        let mut failures = Vec::new();
        let mut applied = self
            .complete_pending_group_creations(&session_token, &mut failures)
            .await?;
        let Ok((signer, auth_gen)) = self.load_enrolled_signer_and_auth_gen() else {
            return if failures.is_empty() {
                Ok(applied)
            } else {
                Err(MLSError::SyncIncomplete { applied, failures })
            };
        };
        let mut owed = Vec::new();
        let inventory = self
            .sync_conversations_list(
                &session_token,
                &canonical_dev_id,
                &signer,
                auth_gen,
                &mut owed,
                &mut failures,
            )
            .await;
        let (inventory_applied, inventory_session_id) = match inventory {
            Ok(page) => {
                inventory_read.set(true);
                page
            }
            Err(error) if inventory_rate_limited(&error) => {
                failures.push(ConversationSyncFailure {
                    conversation_id: "<conversation-inventory>".into(),
                    error: Box::new(error),
                });
                let (entries, mut room_failures) = self
                    .sync_joined_entries(&session_token, &canonical_dev_id, &signer)
                    .await?;
                failures.append(&mut room_failures);
                return Err(MLSError::SyncIncomplete {
                    applied: applied.saturating_add(entries),
                    failures,
                });
            }
            Err(error) => return Err(error),
        };
        applied = applied.saturating_add(inventory_applied);
        let mut welcomed = BTreeSet::new();
        applied = applied.saturating_add(
            self.sync_pending_welcomes(
                &session_token,
                &canonical_dev_id,
                &signer,
                auth_gen,
                inventory_session_id.as_deref(),
                &mut welcomed,
                &mut failures,
            )
            .await?,
        );
        // Owed leaf recoveries, once the Welcomes are in: a conversation with a Welcome pending
        // for this device requests nothing (a just-fulfilled device already holds a leaf).
        let owed_results: Vec<Option<ConversationSyncFailure>> =
            stream::iter(owed.into_iter().filter(|(cid, _)| !welcomed.contains(cid)))
                .map(|(cid, state)| {
                    let session_token = &session_token;
                    let canonical_dev_id = &canonical_dev_id;
                    let signer = &signer;
                    async move {
                        let _guard = self.room_sync.acquire(&cid).await;
                        self.ensure_own_leaf_recovery(
                            session_token,
                            canonical_dev_id,
                            signer,
                            auth_gen,
                            &cid,
                            &state,
                        )
                        .await
                        .err()
                        .map(|error| ConversationSyncFailure {
                            conversation_id: cid,
                            error: Box::new(error),
                        })
                    }
                })
                .buffer_unordered(MAX_CONCURRENT_ROOM_TASKS)
                .collect()
                .await;
        failures.extend(owed_results.into_iter().flatten());

        let convos = self
            .require_db_mls()?
            .backend()
            .list_conversations(None, 200)?;
        let convos_to_sync: Vec<_> = convos
            .into_iter()
            .filter(|convo| {
                !failures
                    .iter()
                    .any(|failure| failure.conversation_id == convo.conversation_id)
            })
            .collect();
        const GET_ENTRIES_NSID: &str = "blue.catbird.chat.getEntries";
        let total_rooms = convos_to_sync.len();
        if total_rooms > 1 {
            self.warm_service_auth_tokens(&session_token, GET_ENTRIES_NSID, total_rooms)
                .await;
        }
        let remaining_rooms = Rc::new(std::cell::Cell::new(total_rooms));
        let convo_results: Vec<(String, Result<u32, MLSError>)> = stream::iter(convos_to_sync)
            .map(|convo| {
                let session_token = &session_token;
                let canonical_dev_id = &canonical_dev_id;
                let signer = &signer;
                let welcome_pending = welcomed.contains(&convo.conversation_id);
                let remaining_rooms = Rc::clone(&remaining_rooms);
                async move {
                    let cid = convo.conversation_id.clone();
                    let remaining = remaining_rooms.get().saturating_sub(1);
                    remaining_rooms.set(remaining);
                    let sync_fut = self.sync_one_conversation(
                        session_token,
                        canonical_dev_id,
                        signer,
                        auth_gen,
                        &convo,
                        welcome_pending,
                    );
                    let res = if total_rooms > 1 && remaining > 0 {
                        let (res, _) = futures_util::future::join(
                            sync_fut,
                            self.warm_service_auth_tokens(
                                session_token,
                                GET_ENTRIES_NSID,
                                remaining,
                            ),
                        )
                        .await;
                        res
                    } else {
                        sync_fut.await
                    };
                    (cid, res)
                }
            })
            .buffer_unordered(MAX_CONCURRENT_ROOM_TASKS)
            .collect()
            .await;
        for (cid, res) in convo_results {
            match res {
                Ok(count) => applied = applied.saturating_add(count),
                Err(error) => failures.push(ConversationSyncFailure {
                    conversation_id: cid,
                    error: Box::new(error),
                }),
            }
        }

        if let Err(error) = self.retry_pending_invite_secret_uploads().await {
            tracing::warn!(%error, "ordinary sync could not load pending invite secret uploads");
        }
        self.finish_sync_archive(None, &canonical_dev_id, &mut failures)
            .await?;
        if failures.is_empty() {
            Ok(applied)
        } else {
            Err(MLSError::SyncIncomplete { applied, failures })
        }
    }

    pub(crate) async fn sync_joined_entries(
        &self,
        token: &str,
        device: &str,
        signer: &SignatureKeyPair,
    ) -> Result<(u32, Vec<ConversationSyncFailure>), MLSError> {
        let rooms = self
            .require_db_mls()?
            .backend()
            .list_conversations(None, i64::MAX as usize)?;
        let mut applied = 0u32;
        let mut failures = Vec::new();
        const GET_ENTRIES_NSID: &str = "blue.catbird.chat.getEntries";
        let total_rooms = rooms.len();
        if total_rooms > 1 {
            self.warm_service_auth_tokens(token, GET_ENTRIES_NSID, total_rooms)
                .await;
        }
        let remaining_rooms = Rc::new(std::cell::Cell::new(total_rooms));
        let outcomes: Vec<(String, Result<u32, MLSError>)> = stream::iter(rooms)
            .map(|room| {
                let remaining_rooms = Rc::clone(&remaining_rooms);
                async move {
                    let cid = room.conversation_id;
                    let remaining = remaining_rooms.get().saturating_sub(1);
                    remaining_rooms.set(remaining);
                    let room_fut = async {
                        let _guard = self.room_sync.acquire(&cid).await;
                        let Some(room) = self.require_db_mls()?.backend().get_conversation(&cid)?
                        else {
                            return Ok(0);
                        };
                        if self.complete_pending_close(token, &cid).await? {
                            return Ok(1);
                        }
                        if self.is_conversation_closed(&cid)? {
                            return Ok(0);
                        }
                        let roster = self.cached_epoch_roster(&room.group_id, room.epoch)?;
                        if !roster
                            .leaves
                            .iter()
                            .any(|(did, leaf)| did == &self.account_did && leaf == device)
                        {
                            return Ok(0);
                        }
                        self.read_room_entries_locked(token, device, signer, &room)
                            .await
                            .map(|(count, _)| count)
                    };
                    let outcome = if total_rooms > 1 && remaining > 0 {
                        let (outcome, _) = futures_util::future::join(
                            room_fut,
                            self.warm_service_auth_tokens(token, GET_ENTRIES_NSID, remaining),
                        )
                        .await;
                        outcome
                    } else {
                        room_fut.await
                    };
                    (cid, outcome)
                }
            })
            .buffer_unordered(MAX_CONCURRENT_ROOM_TASKS)
            .collect()
            .await;
        for (cid, outcome) in outcomes {
            match outcome {
                Ok(count) => applied = applied.saturating_add(count),
                Err(error) => failures.push(ConversationSyncFailure {
                    conversation_id: cid,
                    error: Box::new(error),
                }),
            }
        }
        self.finish_sync_archive(None, device, &mut failures)
            .await?;
        Ok((applied, failures))
    }

    /// A previous send or read can leave archive work even on a poll with zero applied entries.
    /// Flush first, then recompute the signed ACK from durable state for every affected joined
    /// room. A partial archive failure can still have made other rooms' batches durable.
    async fn finish_sync_archive(
        &self,
        scope: Option<&str>,
        device: &str,
        failures: &mut Vec<ConversationSyncFailure>,
    ) -> Result<(), MLSError> {
        if !self.is_auto_labyrinth_flush_enabled()? {
            return Ok(());
        }
        let db = self.require_db_mls()?;
        let rooms: BTreeSet<_> = db
            .backend()
            .list_labyrinth_queue(scope, usize::MAX)?
            .into_iter()
            .map(|row| row.conversation_id)
            .collect();
        if rooms.is_empty() {
            if let Err(error) = self.run_archive_upkeep_on_sync().await {
                tracing::warn!(%error, "archive upkeep deferred");
            }
            return Ok(());
        }
        if let Err(error) = self.flush_labyrinth_queue_impl(scope).await {
            tracing::warn!(%error, "sync archive upload deferred");
        }
        const ACK_ENTRIES_NSID: &str = "blue.catbird.chat.acknowledgeEntries";
        let ack_session_token = self.live_session().map(|(tok, _)| tok);
        let total_rooms = rooms.len();
        if total_rooms > 1 {
            if let Some(session_token) = ack_session_token.as_deref() {
                self.warm_service_auth_tokens(session_token, ACK_ENTRIES_NSID, total_rooms)
                    .await;
            }
        }
        let remaining_rooms = Rc::new(std::cell::Cell::new(total_rooms));
        let ack_failures: Vec<Option<ConversationSyncFailure>> = stream::iter(rooms)
            .map(|cid| {
                let ack_session_token = ack_session_token.as_deref();
                let remaining_rooms = Rc::clone(&remaining_rooms);
                async move {
                    let remaining = remaining_rooms.get().saturating_sub(1);
                    remaining_rooms.set(remaining);
                    let ack_fut = async {
                        let _guard = self.room_sync.acquire(&cid).await;
                        let Some(room) = self.require_db_mls()?.backend().get_conversation(&cid)?
                        else {
                            return Ok(());
                        };
                        if self.is_conversation_closed(&cid)?
                            || !self
                                .cached_epoch_roster(&room.group_id, room.epoch)?
                                .leaves
                                .iter()
                                .any(|(did, leaf)| did == &self.account_did && leaf == device)
                        {
                            return Ok(());
                        }
                        self.acknowledge_entries_up_to_impl(&cid, room.last_seq)
                            .await
                    };
                    let outcome = if total_rooms > 1 && remaining > 0 {
                        if let Some(session_token) = ack_session_token {
                            let (outcome, _) = futures_util::future::join(
                                ack_fut,
                                self.warm_service_auth_tokens(
                                    session_token,
                                    ACK_ENTRIES_NSID,
                                    remaining,
                                ),
                            )
                            .await;
                            outcome
                        } else {
                            ack_fut.await
                        }
                    } else {
                        ack_fut.await
                    };
                    outcome.err().map(|error| ConversationSyncFailure {
                        conversation_id: cid,
                        error: Box::new(error),
                    })
                }
            })
            .buffer_unordered(MAX_CONCURRENT_ROOM_TASKS)
            .collect()
            .await;
        failures.extend(ack_failures.into_iter().flatten());
        Ok(())
    }

    pub(crate) fn is_auto_labyrinth_flush_enabled(&self) -> Result<bool, MLSError> {
        Ok(self
            .require_db_mls()?
            .backend()
            .get_labyrinth_state("status_json")?
            .and_then(|raw| {
                serde_json::from_slice::<catbird_mls::client::LabyrinthBackupStatus>(&raw).ok()
            })
            .is_some_and(|st| st.backup_enabled && st.archive_established))
    }

    /// Fast delta sync for a single active conversation (`getEntries` + ack only for `conversation_id`),
    /// avoiding `O(N)` `getEntries` + `getConversationState` sweeps across unrelated rooms on open/poll.
    /// Falls back to full `sync_impl()` when `conversation_id` is not yet locally present or is retired.
    pub(crate) async fn sync_conversation_impl(
        &self,
        conversation_id: &str,
    ) -> Result<u32, MLSError> {
        let cid = conversation_id.trim();
        if cid.is_empty() {
            return Ok(0);
        }
        let Some((session_token, canonical_dev_id)) = self.live_session() else {
            return Ok(0);
        };
        let Ok((signer, _auth_gen)) = self.load_enrolled_signer_and_auth_gen() else {
            return Ok(0);
        };
        let guard = self.room_sync.acquire(cid).await;
        let Some(convo) = self.require_db_mls()?.backend().get_conversation(cid)? else {
            drop(guard);
            return self.sync_impl().await;
        };
        if self.complete_pending_close(&session_token, cid).await? {
            return Ok(1);
        }
        if self.is_retired(&convo)? {
            drop(guard);
            return self.sync_impl().await;
        }
        let (applied, _) = self
            .read_room_entries_locked(&session_token, &canonical_dev_id, &signer, &convo)
            .await?;
        drop(guard);
        Ok(applied)
    }

    /// `convo`'s journaled close, replayed before its entries (once mls-ds wipes the
    /// conversation, its lost answer never arrives as an echo); otherwise its ordered entries
    /// and then, once they all applied, at most one leaf recovery this device authorizes
    /// ([`Self::fulfill_leaf_recovery`]).
    ///
    /// A conversation a reset retired this device from ([`Self::is_retired`]), before or by this
    /// pass, reads no entry past the reset: none verifies without its group, and mls-ds serves
    /// none to a device whose membership the reset closed. It owes only this device's own
    /// recovery request, unless a Welcome of it is pending ([`Self::ensure_own_leaf_recovery`]),
    /// from the state mls-ds presents; while this device may not read that state, nothing.
    async fn sync_one_conversation(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        convo: &ConversationRow,
        welcome_pending: bool,
    ) -> Result<u32, MLSError> {
        let cid = convo.conversation_id.as_str();
        let _guard = self.room_sync.acquire(cid).await;
        let Some(ref convo) = self.require_db_mls()?.backend().get_conversation(cid)? else {
            return Ok(0);
        };
        if self.complete_pending_close(session_token, cid).await? {
            return Ok(1);
        }
        let mut applied = 0;
        let mut inline_state_opt: Option<Value> = None;
        if !self.is_retired(convo)? {
            let (entries_applied, state_snap) = self
                .read_room_entries_locked(session_token, canonical_dev_id, signer, convo)
                .await?;
            applied = entries_applied;
            inline_state_opt = state_snap;
            // Within its entries either a verified reset moves the row to another group or a
            // self-removing Commit marks this device's local MLS group inactive in place.
            let retired = match self.require_db_mls()?.backend().get_conversation(cid)? {
                Some(row) => self.is_retired(&row)?,
                None => false,
            };
            if !retired {
                let mut state_for_recovery = inline_state_opt;
                let (removed_any, removal_gap) = self
                    .complete_participant_removals_with_state(
                        session_token,
                        canonical_dev_id,
                        signer,
                        auth_gen,
                        cid,
                        state_for_recovery.as_ref(),
                    )
                    .await?;
                if removed_any {
                    // A policy transition mutated server coordinates, invalidating the snapshot.
                    state_for_recovery = None;
                }
                if removal_gap {
                    if let Some(convo_now) =
                        self.require_db_mls()?.backend().get_conversation(cid)?
                    {
                        let (gap_applied, _) = self
                            .read_room_entries_locked(
                                session_token,
                                canonical_dev_id,
                                signer,
                                &convo_now,
                            )
                            .await?;
                        applied = applied.saturating_add(gap_applied);
                    }
                }
                let (recovered, cached_state_resp) = self
                    .fulfill_leaf_recovery_with_state(
                        session_token,
                        canonical_dev_id,
                        signer,
                        auth_gen,
                        cid,
                        state_for_recovery,
                        None,
                    )
                    .await?;
                let leaves_fulfilled = self
                    .fulfill_pending_group_leave_for_conversation_with_state(
                        session_token,
                        canonical_dev_id,
                        signer,
                        auth_gen,
                        cid,
                        if recovered == 0 {
                            cached_state_resp
                        } else {
                            None
                        },
                    )
                    .await
                    .unwrap_or(0);
                let _ = self
                    .maybe_run_channel_maintenance(
                        session_token,
                        canonical_dev_id,
                        signer,
                        auth_gen,
                        cid,
                    )
                    .await;
                return Ok(applied
                    .saturating_add(recovered)
                    .saturating_add(leaves_fulfilled));
            }
        }
        if welcome_pending {
            return Ok(applied);
        }
        // A device retired by removal (whose verified roster no longer lists this account as
        // active) does not owe own-leaf recovery; it waits for a re-invitation and verified
        // acceptance/Welcome rather than acting on an unverified `getConversationState` view.
        let locally_inactive_participant = stored_roster(self.require_db_mls()?.backend(), cid)?
            .is_some_and(|roster| {
                roster
                    .get(&self.account_did)
                    .and_then(|entry| entry["status"].as_str())
                    != Some("active")
            });
        if locally_inactive_participant {
            return Ok(applied);
        }
        let state = match inline_state_opt {
            Some(state) => state,
            None => match self
                .ds_signed_get(
                    session_token,
                    canonical_dev_id,
                    "blue.catbird.chat.getConversationState",
                    &[("actorDeviceId", canonical_dev_id), ("conversationId", cid)],
                    signer,
                )
                .await
            {
                Ok(state) => state,
                Err(error) if is_removal_refusal(&error) => return Ok(applied),
                Err(error) => return Err(error),
            },
        };
        self.ensure_own_leaf_recovery(
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
            cid,
            &state["state"],
        )
        .await?;
        Ok(applied)
    }

    /// The inventory's conversations ([`Self::sync_inventory_item`]); `owed` collects each
    /// `(cid, state)` whose leaf recovery this device owes.
    async fn sync_conversations_list(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        owed: &mut Vec<(String, Value)>,
        failures: &mut Vec<ConversationSyncFailure>,
    ) -> Result<(u32, Option<String>), MLSError> {
        let resp = self
            .ds_signed_get(
                session_token,
                canonical_dev_id,
                "blue.catbird.chat.getConversations",
                &[
                    ("actorDeviceId", canonical_dev_id),
                    ("limit", "100"),
                    ("supportedProtocolVersions", "1"),
                    ("supportedProtocolVersions", "2"),
                ],
                signer,
            )
            .await?;
        let inventory_session_id = resp
            .get("inventorySessionId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let Some(items) = resp
            .get("items")
            .or_else(|| resp.get("conversations"))
            .or_else(|| resp.get("states"))
            .and_then(|v| v.as_array())
        else {
            return Ok((0, inventory_session_id));
        };
        let targets: Vec<(&str, &Value)> = items
            .iter()
            .filter_map(|item| {
                let state = item.get("state").unwrap_or(item);
                let coords = state.get("coordinates").unwrap_or(&Value::Null);
                let cid = coords
                    .get("conversationId")
                    .or_else(|| state.get("conversationId"))
                    .and_then(|v| v.as_str())?;
                Some((cid, state))
            })
            .collect();
        let results: Vec<(String, Result<(u32, Option<(String, Value)>), MLSError>)> =
            stream::iter(targets)
                .map(|(cid, state)| async move {
                    let res = self
                        .sync_inventory_item(
                            session_token,
                            canonical_dev_id,
                            signer,
                            auth_gen,
                            cid,
                            state,
                        )
                        .await;
                    (cid.to_owned(), res)
                })
                .buffer_unordered(MAX_CONCURRENT_ROOM_TASKS)
                .collect()
                .await;
        let mut count = 0u32;
        for (cid, res) in results {
            match res {
                Ok((applied, owed_item)) => {
                    count = count.saturating_add(applied);
                    if let Some(item) = owed_item {
                        owed.push(item);
                    }
                }
                Err(error) => failures.push(ConversationSyncFailure {
                    conversation_id: cid,
                    error: Box::new(error),
                }),
            }
        }
        Ok((count, inventory_session_id))
    }

    /// One inventory conversation: import an incoming `C33` direct request, or act on this
    /// account's group participant row. A pending invitation is accepted
    /// ([`Self::accept_group_invitation`]). An active row without a local conversation (a new or
    /// reinstalled device) owes this device's own recovery request: returns `Some((cid, state))`,
    /// and `sync` sends it once that pass's Welcomes are in ([`Self::ensure_own_leaf_recovery`]).
    #[allow(clippy::too_many_arguments)]
    async fn sync_inventory_item(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
        state: &Value,
    ) -> Result<(u32, Option<(String, Value)>), MLSError> {
        let _guard = self.room_sync.acquire(cid).await;
        let coords = state.get("coordinates").unwrap_or(&Value::Null);
        let kind = state
            .get("conversationKind")
            .or_else(|| state.get("kind"))
            .and_then(|v| v.as_str())
            .unwrap_or("group");
        let db = self.require_db_mls()?;
        let has_local = db.backend().get_conversation(cid)?.is_some();
        if kind == "direct" && !has_local {
            // A pruned opening's terminal state is recorded once; it is never re-fetched.
            if db
                .backend()
                .list_requests(Some(C33_OPENING_UNAVAILABLE))?
                .iter()
                .any(|r| r.conversation_id == cid)
            {
                return Ok((0, None));
            }
            return Ok((
                u32::from(
                    self.import_incoming_c33_direct_request(
                        session_token,
                        canonical_dev_id,
                        signer,
                        cid,
                    )
                    .await?,
                ),
                None,
            ));
        }
        if matches!(kind, "group" | "channel") {
            if has_local {
                let kind_key = crate::security_policy::conversation_kind_key(cid);
                if db.backend().get_account_meta(&kind_key)?.as_deref() != Some(kind) {
                    let ts = now_ms();
                    db.write_tx(|tx| tx.put_account_meta(&kind_key, kind, ts))?;
                }
            }
            let me = state["participants"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|p| p["userDid"].as_str() == Some(self.account_did.as_str()));
            match me.map(|me| (&me["status"], me.get("invitationProvenance"))) {
                Some((status, Some(provenance))) if status == "pending" => {
                    if let Err(error) = self
                        .accept_group_invitation(
                            session_token,
                            canonical_dev_id,
                            signer,
                            auth_gen,
                            cid,
                            state_view_sequencer_did(state),
                            coords,
                            provenance,
                        )
                        .await
                    {
                        if refusal_code(&error).as_deref() != Some("StaleCoordinates") {
                            return Err(error);
                        }
                    }
                }
                Some((status, _)) if status == "active" && !has_local => {
                    return Ok((0, Some((cid.to_owned(), state.clone()))));
                }
                _ => {}
            }
        }
        Ok((0, None))
    }

    /// Accepts this account's pending invitation to `cid` from this device. mls-ds opens the
    /// acceptance's add request with it: the answer's `recovery` view is recorded as this
    /// device's own open request ([`Self::own_request_record`]), so no duplicate is signed.
    #[allow(clippy::too_many_arguments)]
    async fn accept_group_invitation(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
        state_sequencer_did: Option<&str>,
        coords: &Value,
        invitation_provenance: &Value,
    ) -> Result<(), MLSError> {
        let prior = chat_wire::canonicalize_wire_coordinate(coords, Some(cid))?;
        let mut next = prior.clone();
        next["stateVersion"] = json!(prior["stateVersion"].as_i64().unwrap_or(0) + 1);
        let transition_id = uuid::Uuid::new_v4().to_string();
        let recovery_request_id = uuid::Uuid::new_v4().to_string();
        let body = json!({
            "$type": "blue.catbird.chat.defs#participantAcceptanceBody",
            "signatureDomain": "CATBIRD-CHAT-ACCEPT\0",
            "transitionId": transition_id,
            "recoveryRequestId": recovery_request_id,
            "idempotencyKey": transition_id,
            "actorDid": self.account_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_gen,
            "signedAt": chat_wire::now_rfc3339_millis(),
            "prior": prior,
            "next": next,
            "invitationProvenance": invitation_provenance,
        });
        let sequencer_did = self
            .require_db_mls()?
            .backend()
            .get_conversation(cid)?
            .map(|conversation| conversation.sequencer_did)
            .filter(|authority| !authority.is_empty())
            .or_else(|| state_sequencer_did.map(|authority| authority.to_owned()))
            .unwrap_or_else(|| self.home_ds_did.clone());
        let answer = self
            .submit_signed_chat_op_for_authority(
                session_token,
                SignedChatSubmission {
                    device_id: canonical_dev_id,
                    auth_generation: Some(auth_gen),
                    operation: CanonicalOperation::AcceptConversation,
                    body_value: &body,
                    signer,
                },
                Some(&sequencer_did),
            )
            .await?;
        let record = self.own_request_record(
            &answer["recovery"],
            cid,
            canonical_dev_id,
            &recovery_request_id,
            &next,
        )?;
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::own_leaf_recovery_key(cid),
                &record.to_string(),
                now_ms(),
            )
        })
    }

    /// This device's record of its own open request `recovery_request_id` bound to `bound`, from
    /// mls-ds's view of it in an answer ([`chat_wire::own_leaf_recovery_record`]); a view of any
    /// other request is refused.
    fn own_request_record(
        &self,
        view: &Value,
        cid: &str,
        canonical_dev_id: &str,
        recovery_request_id: &str,
        bound: &Value,
    ) -> Result<Value, MLSError> {
        let record =
            chat_wire::own_leaf_recovery_record(view, cid, &self.account_did, canonical_dev_id)?;
        if record["recoveryRequestId"] != recovery_request_id || record["boundCoordinate"] != *bound
        {
            return Err(MLSError::Cryptography(
                "leaf recovery: the answer is not this device's request".into(),
            ));
        }
        Ok(record)
    }

    /// `row` holds no active MLS group and is not closed: a verified reset erased this device's
    /// group ([`Self::apply_reset_activation`]), or a Commit removed this device's leaf (leaving
    /// an inactive `MlsGroup` in `openmls_kv`). Only a verified recovery/rejoin Welcome joins it
    /// again ([`Self::join_pending_welcome`]); until then this device owes its own recovery
    /// request when it is still an active participant ([`Self::ensure_own_leaf_recovery`]).
    fn is_retired(&self, row: &ConversationRow) -> Result<bool, MLSError> {
        if self.is_conversation_closed(&row.conversation_id)? {
            return Ok(false);
        }
        let provider = self.require_db_mls()?.openmls_provider()?;
        Ok(
            !MlsGroup::load(provider.storage(), &GroupId::from_slice(&row.group_id))
                .map_err(|e| MLSError::Internal(format!("load conversation group: {e:?}")))?
                .is_some_and(|group| group.is_active()),
        )
    }

    /// This device's own leaf-recovery request in `cid`, which it owes (a reset retired it, or it
    /// is a new device of an active participant), from `state`: the conversation state as
    /// mls-ds presents it, active and with this account an active participant. A request still
    /// open at `state`'s coordinate is never repeated ([`chat_wire::own_leaf_recovery_open`]);
    /// otherwise this device signs one bound to that coordinate, a `replace` when `state` lists
    /// this exact device's leaf and an `add` otherwise, and records the answer's view of it.
    /// mls-ds refusing it as a duplicate (`LeafRecoveryAlreadyOpen`: one open request per exact
    /// device) records that coordinate for five minutes; a coordinate another transition took
    /// (`StaleCoordinates`) is left to a later sync.
    async fn ensure_own_leaf_recovery(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
        state: &Value,
    ) -> Result<(), MLSError> {
        let current = chat_wire::canonicalize_wire_coordinate(&state["coordinates"], Some(cid))?;
        let is_own = |row: &Value| row["userDid"].as_str() == Some(self.account_did.as_str());
        let active = state["participants"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|participant| is_own(participant) && participant["status"] == "active");
        if current["lifecycle"] != "active" || !active {
            return Ok(());
        }
        let db = self.require_db_mls()?;
        let holds_leaf = state["leaves"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|leaf| is_own(leaf) && leaf["deviceId"] == canonical_dev_id);
        let key = chat_wire::own_leaf_recovery_key(cid);
        let now = now_ms();
        let record = db
            .backend()
            .get_account_meta(&key)?
            .map(|raw| serde_json::from_str::<Value>(&raw))
            .transpose()?;
        let is_channel = state
            .get("conversationKind")
            .and_then(Value::as_str)
            .is_some_and(|k| k == "channel")
            || db
                .backend()
                .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                .as_deref()
                == Some("channel");
        if record.is_some_and(|record| {
            !chat_wire::own_leaf_recovery_superseded_by_own_leaf(&record, holds_leaf)
                && chat_wire::own_leaf_recovery_open_for_kind(
                    &record, &current, cid, now, is_channel,
                )
        }) {
            return Ok(());
        }
        let recovery_kind = if holds_leaf { "replace" } else { "add" };
        let own_admission_proof: Option<Value> = if recovery_kind == "add" {
            db.backend()
                .get_account_meta(chat_wire::OWN_ADMISSION_PROOF_META_KEY)?
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        } else {
            None
        };
        let recovery_request_id = uuid::Uuid::new_v4().to_string();
        let body = chat_wire::leaf_recovery_request_body_with_admission_proof(
            &recovery_request_id,
            &self.account_did,
            canonical_dev_id,
            &derive_key_id(signer.public()),
            auth_gen,
            &current,
            recovery_kind,
            &chat_wire::now_rfc3339_millis(),
            own_admission_proof.as_ref(),
        )?;
        let record = match self
            .submit_signed_chat_op(
                session_token,
                canonical_dev_id,
                Some(auth_gen),
                CanonicalOperation::RequestLeafRecovery,
                &body,
                signer,
            )
            .await
        {
            Ok(answer) => self.own_request_record(
                &answer["recovery"],
                cid,
                canonical_dev_id,
                &recovery_request_id,
                &current,
            )?,
            Err(error) => match refusal_code(&error).as_deref() {
                Some("LeafRecoveryAlreadyOpen") => json!({
                    "boundCoordinate": current,
                    "recoveryKind": recovery_kind,
                    "expiresAtMs": now + 300_000,
                }),
                Some("StaleCoordinates") => return Ok(()),
                _ => return Err(error),
            },
        };
        db.write_tx(|tx| tx.put_account_meta(&key, &record.to_string(), now))
    }

    async fn import_incoming_c33_direct_request(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        cid: &str,
    ) -> Result<bool, MLSError> {
        let ts = now_ms();
        let entries_val = self
            .ds_signed_get(
                session_token,
                canonical_dev_id,
                "blue.catbird.chat.getEntries",
                &[
                    ("actorDeviceId", canonical_dev_id),
                    ("afterSeq", "0"),
                    ("conversationId", cid),
                    ("limit", "100"),
                ],
                signer,
            )
            .await?;
        let Some(entries) = entries_val.get("entries").and_then(|v| v.as_array()) else {
            return Ok(false);
        };
        let Some(raw_dr_entry) = entries.iter().find(|e| {
            e.get("$type").and_then(|t| t.as_str())
                == Some("blue.catbird.chat.defs#directRequestEntry")
                || e.get("entryKind").and_then(|t| t.as_str()) == Some("directRequest")
                || e.get("directRequest").is_some()
        }) else {
            return Ok(false);
        };
        if raw_dr_entry["payloadPruned"] == true
            || (raw_dr_entry.get("directRequest").is_none()
                && raw_dr_entry["$type"] == "blue.catbird.chat.defs#directRequestEntry"
                && catbird_mls::direct_request_bootstrap::is_pruned_opening_entry(raw_dr_entry))
        {
            return self
                .record_pruned_c33_opening(session_token, cid, raw_dr_entry)
                .await;
        }

        let pub_wrapper = raw_dr_entry
            .get("signedRequest")
            .or_else(|| raw_dr_entry.get("directRequest"))
            .unwrap_or(raw_dr_entry);
        let p_body = pub_wrapper.get("body").unwrap_or(pub_wrapper);
        let sender_did = p_body
            .get("actorDid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MLSError::Cryptography("C33 entry missing actorDid".into()))?;
        let sender_device_id = p_body
            .get("actorDeviceId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MLSError::Cryptography("C33 entry missing actorDeviceId".into()))?;
        let request_id = p_body
            .get("requestId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MLSError::Cryptography("C33 entry missing requestId".into()))?;
        let first_message_id = p_body
            .get("firstMessageId")
            .and_then(|v| v.as_str())
            .unwrap_or(request_id);

        let mut peer_map: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
        peer_map.insert(
            sender_did.to_string(),
            self.verify_peer_device_keys_via_pds(session_token, sender_did)
                .await?,
        );
        if let Ok(own_pairs) = self
            .verify_peer_device_keys_via_pds(session_token, &self.account_did)
            .await
        {
            peer_map.insert(self.account_did.clone(), own_pairs);
        }
        let candidate_key = chat_wire::json_bytes(
            &p_body["artifacts"]["metadataSnapshot"]["authorProof"]["signaturePublicKey"],
        )?;
        chat_wire::verify_leaf_pds_map_i4(
            format!("{sender_did}#{sender_device_id}").as_bytes(),
            &candidate_key,
            &peer_map,
        )?;

        let pub_norm = dr_transcript::normalize_read_presentation(
            &serde_json::to_vec(pub_wrapper).map_err(|e| MLSError::Internal(e.to_string()))?,
            "signedDirectRequestPublication",
            false,
        )
        .map_err(|e| MLSError::Cryptography(format!("normalize C33 publication: {e}")))?;
        let pub_norm_bytes =
            serde_json::to_vec(&pub_norm).map_err(|e| MLSError::Internal(e.to_string()))?;
        let verified_pub = dr_transcript::verify_received_signed_request(
            DirectRequestKind::Publish,
            &pub_norm_bytes,
            &candidate_key,
        )
        .map_err(|e| MLSError::Cryptography(format!("verify C33 publication: {e}")))?;

        let vp = verified_pub.body();
        if vp["conversationId"].as_str() != Some(cid)
            || vp["next"]["conversationId"].as_str() != Some(cid)
            || vp["actorDid"].as_str() != Some(sender_did)
            || vp["actorDeviceId"].as_str() != Some(sender_device_id)
            || (vp["actorDid"].as_str() != Some(self.account_did.as_str())
                && vp["recipientDid"].as_str() != Some(self.account_did.as_str()))
        {
            return Err(MLSError::Cryptography(
                "C33 publication conversation/participant mismatch".into(),
            ));
        }
        let recipient_did = vp["recipientDid"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("C33 missing recipientDid".into()))?;
        // A sibling's own opening (another of this account's devices published it, and mls-ds
        // made this device a Welcome recipient) holds the recipient's leaves too.
        let is_incoming = sender_did != self.account_did;
        if !peer_map.contains_key(recipient_did) {
            let pairs = self
                .verify_peer_device_keys_via_pds(session_token, recipient_did)
                .await?;
            peer_map.insert(recipient_did.to_owned(), pairs);
        }
        let effective_seq_did = self
            .resolve_direct_request_coordinator(session_token, sender_did, recipient_did)
            .await?;
        let ctx_val = json!({
            "protocolVersion": "2",
            "requestId": vp["requestId"],
            "firstMessageId": vp["firstMessageId"],
            "conversationId": vp["conversationId"],
            "origin": vp["origin"],
            "actorDid": vp["actorDid"],
            "actorDeviceId": vp["actorDeviceId"],
            "actorKeyId": vp["keyId"],
            "recipientDid": vp["recipientDid"],
            "preparationDigest": vp["preparationDigest"],
        });
        let context_json =
            serde_json::to_vec(&ctx_val).map_err(|e| MLSError::Internal(e.to_string()))?;
        let context_hash = dr_transcript::direct_request_context_hash(&context_json)
            .map_err(|e| MLSError::Cryptography(format!("C33 context_hash: {e}")))?;
        let expected_ctx_hash = chat_wire::json_bytes(&vp["contextHash"])?;
        if expected_ctx_hash.as_slice() != context_hash {
            return Err(MLSError::Cryptography("C33 contextHash mismatch".into()));
        }

        let artifact = &vp["artifacts"];
        let deliveries_arr = artifact["welcome"]["deliveries"]
            .as_array()
            .ok_or_else(|| MLSError::invalid_input("C33 welcome missing deliveries"))?;
        let mut local_pkg_ref: Option<Vec<u8>> = None;
        let mut refs: Vec<Vec<u8>> = Vec::with_capacity(deliveries_arr.len());
        for d in deliveries_arr {
            let r = chat_wire::json_bytes(&d["provenance"]["keyPackageRef"])?;
            if d.get("recipientDid").and_then(|v| v.as_str()) == Some(self.account_did.as_str())
                && d.get("recipientDeviceId").and_then(|v| v.as_str()) == Some(canonical_dev_id)
            {
                local_pkg_ref = Some(r.clone());
            }
            refs.push(r);
        }
        let import_until = chrono::DateTime::parse_from_rfc3339(
            vp["importUntil"]
                .as_str()
                .ok_or_else(|| MLSError::invalid_input("C33 missing importUntil"))?,
        )
        .map_err(|e| MLSError::invalid_input(format!("C33 importUntil: {e}")))?
        .timestamp()
        .max(0) as u64;
        let opening_commitment: [u8; 32] = chat_wire::json_bytes(&vp["archiveCommitment"])?
            .try_into()
            .map_err(|_| MLSError::Cryptography("C33 archiveCommitment must be 32 bytes".into()))?;
        let original_sender_attestation = OriginalSenderArchiveAttestationEnvelope::from_aad_json(
            vp.get("originalSenderAttestation").ok_or_else(|| {
                MLSError::Cryptography("C33 publication missing original sender attestation".into())
            })?,
        )?;
        if original_sender_attestation.sender_did != sender_did
            || original_sender_attestation.sender_device_id != sender_device_id
        {
            return Err(MLSError::Cryptography(
                "C33 original sender attestation attribution mismatch".into(),
            ));
        }
        original_sender_attestation.verify(cid, first_message_id, &opening_commitment)?;

        let bootstrap = DirectRequestBootstrap {
            context_json,
            context_hash,
            coordinates: vp["next"].clone(),
            import_until,
            expected_package_refs: refs.clone(),
            genesis_group_info: chat_wire::json_bytes(&artifact["genesisGroupInfo"]["bytes"])?,
            add_commit: chat_wire::json_bytes(&artifact["addCommit"]["bytes"])?,
            final_group_info: chat_wire::json_bytes(&artifact["finalGroupInfo"]["bytes"])?,
            welcome: chat_wire::json_bytes(&artifact["welcome"]["opaqueWelcome"])?,
            metadata_nonce: chat_wire::json_bytes(&artifact["metadataSnapshot"]["nonce"])?,
            metadata_ciphertext: chat_wire::json_bytes(
                &artifact["metadataSnapshot"]["ciphertext"],
            )?,
            initial_ciphertext: chat_wire::json_bytes(&artifact["initialCiphertext"])?,
            archive_commitment: opening_commitment,
            original_sender_attestation,
            opening: None,
        };
        let publication_receipt = raw_dr_entry.get("publicationReceipt").ok_or_else(|| {
            MLSError::Cryptography("C33 entry missing signed publicationReceipt".into())
        })?;
        let publication_receipt = dr_transcript::normalize_read_presentation(
            &serde_json::to_vec(publication_receipt)
                .map_err(|e| MLSError::Internal(e.to_string()))?,
            "signedDirectRequestReceipt",
            true,
        )
        .map_err(|e| MLSError::Cryptography(format!("C33 publication receipt: {e}")))?;
        let authority_doc = self
            .resolve_did_document(session_token, &effective_seq_did)
            .await?
            .ok_or_else(|| {
                MLSError::Cryptography("C33 receipt authority document unavailable".into())
            })?;
        let receipt_method = publication_receipt
            .pointer("/body/keyId")
            .and_then(Value::as_str)
            .ok_or_else(|| MLSError::Cryptography("C33 outcome missing receipt keyId".into()))?;
        let receipt_key = dr_transcript::resolve_direct_request_receipt_key_for_authority(
            &effective_seq_did,
            &authority_doc,
            receipt_method,
        )
        .map_err(|e| MLSError::Cryptography(format!("C33 receipt key: {e}")))?;
        let entry_receipt = raw_dr_entry.get("sequencerReceipt").ok_or_else(|| {
            MLSError::Cryptography("C33 entry missing I13 sequencerReceipt".into())
        })?;
        // The exact retained method that signed this opening, never a fixed generation (G3).
        let sequencer_receipt_key = chat_wire::decode_p256_sec1_from_did_doc(
            &authority_doc,
            &effective_seq_did,
            chat_wire::sequencer_receipt_kid(&effective_seq_did, entry_receipt)?,
        )?;
        let (entry_seq, _, dr_rcpt_json) =
            catbird_mls::direct_request_bootstrap::verify_opening_receipt(
                &bootstrap,
                entry_receipt,
                &effective_seq_did,
                &sequencer_receipt_key,
            )?;
        let (_, _, outcome_rcpt_json) =
            catbird_mls::direct_request_bootstrap::verify_opening_receipt(
                &bootstrap,
                &publication_receipt["body"]["receipt"]["sequencerReceipt"],
                &effective_seq_did,
                &sequencer_receipt_key,
            )?;
        let entry_seq = i64::try_from(entry_seq)
            .map_err(|_| MLSError::Cryptography("C33 entry sequence overflow".into()))?;
        if raw_dr_entry["seq"].as_i64() != Some(entry_seq)
            || dr_rcpt_json != outcome_rcpt_json
            || raw_dr_entry["entryId"].as_str() != Some(first_message_id)
        {
            return Err(MLSError::Cryptography(
                "C33 entry and outcome receipt mismatch".into(),
            ));
        }
        let welcome_input = DirectRequestWelcomeInput {
            bootstrap: bootstrap.clone(),
            publication_request: pub_norm_bytes.clone(),
            actor_signature_public_key: candidate_key,
            preparation_request_digest: chat_wire::json_bytes(&vp["preparationRequestDigest"])?
                .try_into()
                .map_err(|_| {
                    MLSError::Cryptography("C33 preparation digest must be 32 bytes".into())
                })?,
            local_identity: format!("{}#{}", self.account_did, canonical_dev_id).into_bytes(),
            local_package_ref: local_pkg_ref.ok_or_else(|| {
                MLSError::Cryptography("C33 Welcome was not addressed to this device".into())
            })?,
            published_receipt: serde_json::to_vec(&publication_receipt)
                .map_err(|e| MLSError::Internal(e.to_string()))?,
            receipt_authority_did: effective_seq_did.clone(),
            receipt_authority_key: receipt_key,
            sequencer_receipt_authority_key: sequencer_receipt_key,
        };
        require_browser_welcome_receipt_inputs(
            &welcome_input.preparation_request_digest,
            &welcome_input.published_receipt,
            &welcome_input.receipt_authority_did,
            &welcome_input.receipt_authority_key,
        )?;
        catbird_mls::direct_request_shared_crypto::validate_request_welcome_receipt(
            &welcome_input,
        )?;
        let pub_norm_str = String::from_utf8(pub_norm_bytes)
            .map_err(|e| MLSError::Internal(format!("C33 pub UTF-8: {e}")))?;
        let coords_canon = chat_wire::canonicalize_wire_coordinate(&vp["next"], Some(cid))?;
        let coords_str =
            serde_json::to_string(&coords_canon).map_err(|e| MLSError::Internal(e.to_string()))?;
        let metadata_snapshot_str =
            serde_json::to_string(&artifact["metadataSnapshot"]).map_err(|error| {
                MLSError::Internal(format!("serialize C33 metadata snapshot: {error}"))
            })?;

        let db = self.require_db_mls()?;
        db.write_tx(|tx| {
            // Workstream C `C-Q1` (`openmls#2316`): stage Welcome strictly in a copy-on-write
            // `KvWriteOverlay` so a damaged or unauthorized Welcome NEVER deletes a one-time
            // `KeyPackageBundle` from OPFS SQLite; apply the batch only after full verification.
            let overlay = KvWriteOverlay::new(tx);
            let (group_id, epoch, intro_json, opening, expected_member_dids) = {
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
                let mls_welcome =
                    MlsMessageIn::tls_deserialize_exact(&bootstrap.welcome).map_err(|e| {
                        MLSError::Cryptography(format!("deserialize C33 Welcome: {e:?}"))
                    })?;
                let MlsMessageBodyIn::Welcome(welcome) = mls_welcome.extract() else {
                    return Err(MLSError::Cryptography(
                        "C33 opaqueWelcome is not an MLS Welcome".into(),
                    ));
                };
                let staged = catbird_mls::sim_hooks::build_staged_welcome_at(
                    &provider,
                    &build_join_config(),
                    welcome,
                    None,
                    ts.max(0) as u64 / 1000,
                )
                .map_err(|e| MLSError::Cryptography(format!("stage C33 Welcome: {e:?}")))?;
                let sender_member = staged
                    .welcome_sender()
                    .map_err(|e| MLSError::Cryptography(format!("welcome_sender: {e:?}")))?;
                chat_wire::verify_leaf_pds_map_i4(
                    sender_member.credential().serialized_content(),
                    sender_member.signature_key().as_slice(),
                    &peer_map,
                )?;
                let mut group = staged
                    .into_group(&provider)
                    .map_err(|e| MLSError::Cryptography(format!("into_group C33: {e:?}")))?;
                for m in group.members() {
                    chat_wire::verify_leaf_pds_map_i4(
                        m.credential.serialized_content(),
                        m.signature_key.as_slice(),
                        &peer_map,
                    )?;
                }
                let group_id = group.group_id().as_slice().to_vec();
                let epoch = group.epoch().as_u64() as i64;
                let (intro_json, opening) = match decrypt_introduction_with_provider(
                    &provider,
                    &mut group,
                    &welcome_input,
                )? {
                    DirectRequestIntroductionResult::Ready { plaintext, opening } => {
                        let intro_val =
                            dr_transcript::decode_direct_request_introduction(&plaintext)
                                .map_err(|e| MLSError::Cryptography(format!("decode C33: {e}")))?;
                        let txt = intro_val.get("text").and_then(|v| v.as_str()).unwrap_or("");
                        (json!({ "text": txt }).to_string(), Some(opening))
                    }
                    DirectRequestIntroductionResult::Unavailable { code } => (
                        json!({ "text": format!("[unavailable:{code}]") }).to_string(),
                        None,
                    ),
                };
                let expected_member_dids = crate::wasm_client_mutations::member_root_dids(&group)?;
                (group_id, epoch, intro_json, opening, expected_member_dids)
            };
            overlay.into_batch().apply(tx)?;
            let space_uri = Some(crate::wasm_client::conversation_space_uri(
                &effective_seq_did,
                cid,
                0,
            ));
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group_id.clone(),
                generation: 0,
                epoch,
                last_seq: entry_seq,
                sequencer_did: effective_seq_did.clone(),
                space_uri: space_uri.clone(),
                title: None,
                unread_count: i64::from(is_incoming),
                updated_at_ms: ts,
            })?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &coords_str, ts)?;
            tx.put_account_meta(&format!("c33_publication_json:{cid}"), &pub_norm_str, ts)?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{cid}"),
                &metadata_snapshot_str,
                ts,
            )?;
            tx.put_account_meta(
                &crate::security_policy::conversation_kind_key(cid),
                "direct",
                ts,
            )?;
            let mut c33_roster = serde_json::Map::new();
            c33_roster.insert(
                sender_did.to_string(),
                json!({ "role": "admin", "status": "active" }),
            );
            c33_roster.insert(
                recipient_did.to_string(),
                json!({ "role": "admin", "status": "pending" }),
            );
            store_roster(tx, cid, &Value::Object(c33_roster), ts)?;
            tx.put_labyrinth_state(
                &format!("c33_opening_receipt:{cid}:{first_message_id}"),
                dr_rcpt_json.as_bytes(),
                ts,
            )?;
            tx.upsert_request(&RequestRow {
                request_id: request_id.to_string(),
                conversation_id: cid.to_string(),
                sender_did: sender_did.to_string(),
                recipient_did: recipient_did.to_string(),
                consent: if is_incoming {
                    "incomingPending".to_string()
                } else {
                    "outgoingPending".to_string()
                },
                first_message_id: Some(first_message_id.to_string()),
                first_message_archived: false,
                payload_json: intro_json.clone(),
                expires_at_ms: (import_until as i64).saturating_mul(1000),
                updated_at_ms: ts,
            })?;
            tx.insert_message(&MessageRow {
                message_id: first_message_id.to_string(),
                conversation_id: cid.to_string(),
                group_id: group_id.clone(),
                epoch,
                seq: entry_seq,
                sender_did: sender_did.to_string(),
                sender_device_id: sender_device_id.to_string(),
                plaintext_json: intro_json.clone(),
                created_at_ms: ts,
                is_own: !is_incoming,
            })?;
            // A sibling's own opening is its sending device's archive duty: never staged here.
            if let Some(opening) = opening.filter(|_| is_incoming) {
                let staged_opening = QueuedLabyrinthArchivePayload {
                    version: 1,
                    message_id: first_message_id.to_string(),
                    conversation_id: cid.to_string(),
                    group_id_hex: hex::encode(&group_id),
                    epoch,
                    seq: entry_seq,
                    expected_member_dids,
                    sender_did: sender_did.to_string(),
                    sender_device_id: sender_device_id.to_string(),
                    sequencer_did: effective_seq_did,
                    space_uri,
                    plaintext_json: intro_json.clone(),
                    labyrinth_frame_json: String::from_utf8(opening.canonical_payload_bytes)
                        .map_err(|e| {
                            MLSError::Cryptography(format!("C33 canonical opening frame: {e}"))
                        })?,
                    mls_ciphertext_b64: STANDARD.encode(&bootstrap.initial_ciphertext),
                    frame_nonce_b64: Some(STANDARD.encode(opening.frame_nonce)),
                    sequencer_receipt_json: Some(dr_rcpt_json),
                    original_sender_attestation_json: Some(
                        serde_json::to_string(&bootstrap.original_sender_attestation).map_err(
                            |error| {
                                MLSError::Internal(format!(
                                    "serialize C33 original sender attestation: {error}"
                                ))
                            },
                        )?,
                    ),
                    created_at_ms: ts,
                };
                tx.put_labyrinth_state(
                    &format!("native.message:{cid}:{first_message_id}"),
                    &serde_json::to_vec(&staged_opening)
                        .map_err(|e| MLSError::Internal(e.to_string()))?,
                    ts,
                )?;
                tx.put_account_meta(
                    &format!("c33_pending_opening:{cid}"),
                    &serde_json::to_string(&staged_opening)
                        .map_err(|e| MLSError::Internal(e.to_string()))?,
                    ts,
                )?;
            }
            if let Some(marker) = tx.applied_deletion_marker(cid, sender_did)? {
                tx.purge_covered_account_data(cid, sender_did, &marker)?;
            }
            Ok(())
        })?;
        Ok(true)
    }

    /// An opening pruned before this device imported it keeps only its receipts: no Welcome,
    /// preview or acceptance can follow. Its participants come from signed evidence alone: the
    /// coordinator's outcome names the sender, and this account, which never imported the
    /// opening, is the recipient. Their homes select the coordinator; no inventory field does.
    async fn record_pruned_c33_opening(
        &self,
        session_token: &str,
        cid: &str,
        entry: &Value,
    ) -> Result<bool, MLSError> {
        let missing = |what: &str| MLSError::Cryptography(format!("C33 pruned opening: {what}"));
        // Read unverified only to select the coordinator, whose verified outcome must then name
        // the same sender.
        let sender_did = entry
            .pointer("/publicationReceipt/body/receipt/actorDid")
            .and_then(Value::as_str)
            .ok_or_else(|| missing("outcome actorDid"))?;
        if sender_did == self.account_did {
            // ponytail: re-read every sync. Nothing signed names the recipient of an own opening
            // another device published, so it is never recorded; keep a local skip marker if
            // such openings become common.
            return Ok(false);
        }
        let recipient_did = self.account_did.as_str();
        let authority = self
            .resolve_direct_request_coordinator(session_token, sender_did, recipient_did)
            .await?;
        let document = self
            .resolve_did_document(session_token, &authority)
            .await?
            .ok_or_else(|| missing("receipt authority document"))?;
        let receipt = catbird_mls::direct_request_bootstrap::verify_pruned_opening_entry(
            entry, cid, &authority, &document,
        )?;
        if receipt["actorDid"].as_str() != Some(sender_did) {
            return Err(missing("receipt sender binding"));
        }
        let row = RequestRow {
            request_id: receipt["requestId"]
                .as_str()
                .ok_or_else(|| missing("requestId"))?
                .to_string(),
            conversation_id: cid.to_string(),
            sender_did: sender_did.to_string(),
            recipient_did: recipient_did.to_string(),
            consent: C33_OPENING_UNAVAILABLE.to_string(),
            first_message_id: receipt["firstMessageId"].as_str().map(str::to_owned),
            first_message_archived: false,
            payload_json: json!({ "unavailable": "OpeningPruned" }).to_string(),
            expires_at_ms: 0,
            updated_at_ms: now_ms(),
        };
        self.require_db_mls()?
            .write_tx(|tx| tx.upsert_request(&row))?;
        Ok(false)
    }

    async fn acquire_inventory_session_id_wasm(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Option<String>, MLSError> {
        let resp = self
            .ds_signed_get(
                session_token,
                canonical_dev_id,
                "blue.catbird.chat.getConversations",
                &[
                    ("actorDeviceId", canonical_dev_id),
                    ("limit", "1"),
                    ("supportedProtocolVersions", "1"),
                    ("supportedProtocolVersions", "2"),
                ],
                signer,
            )
            .await?;
        Ok(resp
            .get("inventorySessionId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned))
    }

    /// This device's pending Welcomes ([`Self::join_pending_welcome`]); `welcomed` collects the
    /// conversation of every one listed, joined or not.
    #[allow(clippy::too_many_arguments)]
    async fn sync_pending_welcomes(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        inventory_session_id: Option<&str>,
        welcomed: &mut BTreeSet<String>,
        failures: &mut Vec<ConversationSyncFailure>,
    ) -> Result<u32, MLSError> {
        let owned_sid = if inventory_session_id.is_none() {
            self.acquire_inventory_session_id_wasm(session_token, canonical_dev_id, signer)
                .await?
        } else {
            None
        };
        let mut query_pairs: Vec<(&str, &str)> = vec![("actorDeviceId", canonical_dev_id)];
        if let Some(sid) = inventory_session_id.or(owned_sid.as_deref()) {
            query_pairs.push(("inventorySessionId", sid));
        }
        query_pairs.extend_from_slice(&[
            ("limit", "100"),
            ("supportedProtocolVersions", "1"),
            ("supportedProtocolVersions", "2"),
        ]);
        let resp = self
            .ds_signed_get(
                session_token,
                canonical_dev_id,
                "blue.catbird.chat.getPendingWelcomes",
                &query_pairs,
                signer,
            )
            .await?;
        let Some(welcomes) = resp
            .get("items")
            .or_else(|| resp.get("welcomes"))
            .or_else(|| resp.get("deliveries"))
            .and_then(|v| v.as_array())
        else {
            return Ok(0);
        };
        let welcome_targets: Vec<(&str, &Value)> = welcomes
            .iter()
            .filter_map(|raw_item| {
                let w_env = raw_item
                    .get("welcome")
                    .filter(|v| v.is_object())
                    .unwrap_or(raw_item);
                let coords = w_env
                    .get("coordinates")
                    .or_else(|| raw_item.get("coordinates"))
                    .unwrap_or(&Value::Null);
                let cid = coords
                    .get("conversationId")
                    .or_else(|| w_env.get("conversationId"))
                    .or_else(|| raw_item.get("conversationId"))
                    .and_then(|v| v.as_str())?;
                Some((cid, raw_item))
            })
            .collect();
        for &(cid, _) in &welcome_targets {
            welcomed.insert(cid.to_owned());
        }
        let results: Vec<(String, Result<bool, MLSError>)> = stream::iter(welcome_targets)
            .map(|(cid, raw_item)| async move {
                let res = self
                    .join_pending_welcome(
                        session_token,
                        canonical_dev_id,
                        signer,
                        auth_gen,
                        raw_item,
                        cid,
                    )
                    .await;
                (cid.to_owned(), res)
            })
            .buffer_unordered(MAX_CONCURRENT_ROOM_TASKS)
            .collect()
            .await;
        let mut joined = 0u32;
        for (cid, res) in results {
            match res {
                Ok(joined_one) => joined = joined.saturating_add(u32::from(joined_one)),
                Err(error) => failures.push(ConversationSyncFailure {
                    conversation_id: cid,
                    error: Box::new(error),
                }),
            }
        }
        Ok(joined)
    }

    /// One pending Welcome `raw_item` of `cid`: joined as the Welcome of its verified
    /// fulfillment and acknowledged (`true`); acknowledged only, when this conversation is
    /// already joined (its row and MLS group exist); or neither joined nor acknowledged when it
    /// is a direct request's or does not verify yet (`false`: a later sync retries it). A row
    /// a reset retired joins only as such a verified Welcome.
    async fn join_pending_welcome(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        raw_item: &Value,
        cid: &str,
    ) -> Result<bool, MLSError> {
        let _guard = self.room_sync.acquire(cid).await;
        let w_env = raw_item
            .get("welcome")
            .filter(|v| v.is_object())
            .unwrap_or(raw_item);
        let welcome_id = w_env
            .get("welcomeId")
            .or_else(|| raw_item.get("welcomeId"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let coords = w_env
            .get("coordinates")
            .or_else(|| raw_item.get("coordinates"))
            .unwrap_or(&Value::Null);
        let transition_seq = w_env
            .get("transitionSeq")
            .or_else(|| raw_item.get("transitionSeq"))
            .or_else(|| w_env.get("seq"))
            .and_then(|v| v.as_i64())
            .unwrap_or(1);

        let is_dr_welcome = w_env.get("$type").and_then(|t| t.as_str())
            == Some("blue.catbird.chat.defs#directRequestWelcomeView");
        let db = self.require_db_mls()?;
        // Already joined: the local row and its MLS group. A row whose group a verified reset
        // retired joins again like a new device, only through a verified recovery Welcome.
        let retired = match db.backend().get_conversation(cid)? {
            Some(row) if self.is_retired(&row)? => Some(row),
            Some(_) => {
                let has_pending_request = db
                    .backend()
                    .list_requests(None)?
                    .iter()
                    .any(|r| r.conversation_id == cid && r.consent != "accepted");
                let status_str = w_env.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if !welcome_id.is_empty()
                    && status_str != "acknowledged"
                    && !is_dr_welcome
                    && !has_pending_request
                {
                    let coords_canon = chat_wire::canonicalize_wire_coordinate(coords, Some(cid))
                        .or_else(|_| self.load_or_build_conversation_coords(cid))?;
                    let ack_body = json!({
                        "$type": "blue.catbird.chat.defs#welcomeAcknowledgementBody",
                        "signatureDomain": "CATBIRD-CHAT-WELCOME-ACK\0",
                        "welcomeId": welcome_id,
                        "transitionSeq": transition_seq,
                        "coordinates": coords_canon,
                        "actorDid": self.account_did,
                        "actorDeviceId": canonical_dev_id,
                        "keyId": derive_key_id(signer.public()),
                        "authGeneration": auth_gen,
                        "idempotencyKey": uuid::Uuid::new_v4().to_string(),
                        "signedAt": chat_wire::now_rfc3339_millis(),
                    });
                    let _ = self
                        .submit_signed_chat_op(
                            session_token,
                            canonical_dev_id,
                            Some(auth_gen),
                            CanonicalOperation::AcknowledgeWelcome,
                            &ack_body,
                            signer,
                        )
                        .await;
                }
                return Ok(false);
            }
            None => None,
        };

        let sequencer_did = w_env
            .get("sequencerDid")
            .or_else(|| raw_item.get("sequencerDid"))
            .and_then(|v| v.as_str())
            .unwrap_or(&self.home_ds_did);
        let Ok(welcome_bytes) = w_env
            .get("opaqueWelcome")
            .or_else(|| raw_item.get("opaqueWelcome"))
            .or_else(|| w_env.get("welcome").and_then(|w| w.get("opaqueWelcome")))
            .or_else(|| w_env.get("bytes"))
            .ok_or_else(|| MLSError::invalid_input("missing opaqueWelcome"))
            .and_then(chat_wire::json_bytes)
        else {
            return Ok(false);
        };
        // A direct-request Welcome joins only through the checked `C33` import (signed
        // publication, coordinator outcome and `I13` receipt), never here: the DS's direct view
        // is refused and not acknowledged.
        if is_dr_welcome {
            return Ok(false);
        }
        let next = match self
            .join_recovery_welcome(
                session_token,
                canonical_dev_id,
                signer,
                raw_item,
                cid,
                transition_seq,
                &welcome_bytes,
                sequencer_did,
                retired.as_ref(),
            )
            .await
        {
            Ok(next) => next,
            Err(error) => {
                // Neither joined nor acknowledged: a later sync retries it.
                tracing::warn!(conversation_id = cid, %error, "Welcome not joined");
                return Ok(false);
            }
        };

        if !welcome_id.is_empty() {
            let ack_body = json!({
                "$type": "blue.catbird.chat.defs#welcomeAcknowledgementBody",
                "signatureDomain": "CATBIRD-CHAT-WELCOME-ACK\0",
                "welcomeId": welcome_id,
                "transitionSeq": transition_seq,
                "coordinates": next,
                "actorDid": self.account_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_gen,
                "idempotencyKey": uuid::Uuid::new_v4().to_string(),
                "signedAt": chat_wire::now_rfc3339_millis(),
            });
            let _ = self
                .submit_signed_chat_op(
                    session_token,
                    canonical_dev_id,
                    Some(auth_gen),
                    CanonicalOperation::AcknowledgeWelcome,
                    &ack_body,
                    signer,
                )
                .await;
        }
        Ok(true)
    }

    /// Join `cid` from a generic Welcome only as the verified Welcome of the signed
    /// `leafRecoveryFulfillmentEntry` sequenced at its `transition_seq` (mls-ds makes the added
    /// device a recipient of that entry), so a direct request's Welcome, which has none, never
    /// joins here. Its I13 receipt must verify under the retained sequencer and bind that exact
    /// entry sequence and signed request. Staged without consuming it, the Welcome's group must
    /// hold the fulfiller `actorDid#actorDeviceId` under its PDS-authorized key; the body verifies
    /// under that key and must deliver exactly these Welcome bytes to this device under the
    /// request whose `addLeafByRecovery` adds it. A `retired` row (its group erased by a verified reset)
    /// rejoins only at its generation or a later one, in place: its history, unread count and
    /// pinned sequencer stay. Joined, every leaf is PDS-authorized (`I4`) and the body's signed
    /// `next` must name the group: it becomes the conversation's coordinates, with the cursor at
    /// `transition_seq`, and the fulfillment answered this device's own request.
    ///
    /// The recovery attestation in the Welcome's GroupInfo, whose signature staging verifies
    /// under the Welcome sender's leaf, grants this device its verified roster only when that
    /// sender is exactly the fulfiller's leaf ([`chat_wire::attested_roster`]). Its history policy
    /// is accepted only after the signed fulfillment, next coordinate and sequencer receipt
    /// verify; an absent or malformed policy fails closed OFF. Returns `next`, for acknowledgement.
    #[allow(clippy::too_many_arguments)]
    async fn join_recovery_welcome(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        view: &Value,
        cid: &str,
        transition_seq: i64,
        welcome_bytes: &[u8],
        sequencer_did: &str,
        retired: Option<&ConversationRow>,
    ) -> Result<Value, MLSError> {
        let ts = now_ms();
        let operation_secs = ts.max(0) as u64 / 1000;
        let refused = |what: &str| MLSError::Cryptography(format!("recovery Welcome: {what}"));
        let after = transition_seq.saturating_sub(1).to_string();
        let page = self
            .ds_signed_get(
                session_token,
                canonical_dev_id,
                "blue.catbird.chat.getEntries",
                &[
                    ("actorDeviceId", canonical_dev_id),
                    ("afterSeq", &after),
                    ("conversationId", cid),
                    ("limit", "1"),
                ],
                signer,
            )
            .await?;
        let entry = page["entries"]
            .get(0)
            .filter(|entry| {
                entry["seq"] == transition_seq
                    && chat_wire::signed_entry_kind(entry).is_ok_and(|kind| {
                        matches!(
                            kind,
                            SignedMutationKind::LeafRecoveryFulfillment
                                | SignedMutationKind::BatchMembershipFulfillment
                        )
                    })
            })
            .ok_or_else(|| {
                refused(
                    "no leafRecoveryFulfillmentEntry or batchMembershipFulfillmentEntry at its transitionSeq",
                )
            })?;
        let fulfillment_kind = chat_wire::signed_entry_kind(entry)?;
        let signed = &entry["signedRequest"];
        let fulfiller_did = signed["body"]["actorDid"].as_str().unwrap_or_default();
        let fulfiller_device = signed["body"]["actorDeviceId"].as_str().unwrap_or_default();
        let fulfiller_leaf = format!("{fulfiller_did}#{fulfiller_device}").into_bytes();
        let w_env = view
            .get("welcome")
            .filter(|v| v.is_object())
            .unwrap_or(view);
        let metadata_author_did = signed
            .pointer("/body/metadataSnapshot/authorProof/authorDid")
            .and_then(Value::as_str);
        let metadata_author_device = signed
            .pointer("/body/metadataSnapshot/authorProof/authorDeviceId")
            .and_then(Value::as_str);

        let db = self.require_db_mls()?;
        let is_channel = fulfillment_kind == SignedMutationKind::BatchMembershipFulfillment
            || view.get("conversationKind").and_then(Value::as_str) == Some("channel")
            || w_env.get("conversationKind").and_then(Value::as_str) == Some("channel")
            || db
                .backend()
                .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                .as_deref()
                == Some("channel")
            || db
                .backend()
                .get_account_meta(&format!("expected_channel_binding:{cid}"))?
                .is_some();

        // Out-of-band `RatchetTree` check (`Spec §6.2 #1`): inspect GroupInfo inside a read-only
        // overlay (zero OPFS mutation). When extension `2` is omitted (all `channel` Welcomes and
        // trees >128 KiB), fetch binary TLS tree via `blue.catbird.chat.getRatchetTree`; OpenMLS
        // checks `tree_hash(fetched) == GroupContext.tree_hash` fail-closed before installing (`O8`).
        let oob_tree_info = {
            let overlay = KvWriteOverlay::new(db.backend());
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
            if let Some(old_row) = retired {
                if let Some(mut old_group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_row.group_id))
                        .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
                {
                    old_group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete retired group: {e:?}")))?;
                }
            }
            let MlsMessageBodyIn::Welcome(welcome_peek) =
                MlsMessageIn::tls_deserialize_exact(welcome_bytes)
                    .map_err(|e| MLSError::Cryptography(format!("deserialize Welcome: {e:?}")))?
                    .extract()
            else {
                return Err(MLSError::Cryptography("not a Welcome".into()));
            };
            catbird_mls::sim_hooks::peek_welcome_oob_ratchet_tree_info(
                &provider,
                &build_join_config(),
                welcome_peek,
            )
            .map_err(|e| MLSError::Cryptography(format!("peek Welcome OOB tree info: {e:?}")))?
        };
        let oob_ratchet_tree = if !oob_tree_info.has_inline_ratchet_tree {
            let gen_hint = signed
                .pointer("/body/next/generation")
                .or_else(|| w_env.pointer("/coordinates/generation"))
                .or_else(|| view.pointer("/coordinates/generation"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            Some(
                self.fetch_out_of_band_ratchet_tree(
                    session_token,
                    cid,
                    gen_hint,
                    oob_tree_info.epoch,
                    &oob_tree_info.tree_hash,
                    canonical_dev_id,
                    signer,
                )
                .await?,
            )
        } else {
            None
        };

        let mut candidate_dids: BTreeMap<String, ()> = BTreeMap::new();
        if is_channel {
            // Scheduled `D-1` (`Spec §6.4 #4`): on `channel`, synchronously verify ONLY own DID,
            // fulfiller DID, and `metadataAuthorProof` admin DID — never trigger a 1,000-PDS storm.
            candidate_dids.insert(self.account_did.clone(), ());
            if !fulfiller_did.is_empty() {
                candidate_dids.insert(fulfiller_did.to_owned(), ());
            }
            if let Some(adid) = metadata_author_did {
                candidate_dids.insert(adid.to_owned(), ());
            }
        } else {
            chat_wire::collect_dids_from_json(view, &mut candidate_dids);
            chat_wire::collect_dids_from_json(entry, &mut candidate_dids);
            candidate_dids.insert(self.account_did.clone(), ());
        }
        // Staged over `KvWriteOverlay`: OpenMLS's one-time KeyPackageBundle deletion never
        // reaches `openmls_kv` before the fulfillment verifies.
        let (
            fulfiller_key,
            attestation,
            ff03_transfer_bytes,
            leaf_dids,
            leaf_count_in_tree,
            recipient_ref_bytes,
        ) = {
            let overlay = KvWriteOverlay::new(db.backend());
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
            if let Some(old_row) = retired {
                if let Some(mut old_group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_row.group_id))
                        .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
                {
                    old_group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete retired group: {e:?}")))?;
                }
            }
            let MlsMessageBodyIn::Welcome(ref_welcome) =
                MlsMessageIn::tls_deserialize_exact(welcome_bytes)
                    .map_err(|e| MLSError::Cryptography(format!("deserialize Welcome: {e:?}")))?
                    .extract()
            else {
                return Err(MLSError::Cryptography("not a Welcome".into()));
            };
            let [welcome_recipient] = ref_welcome.secrets() else {
                return Err(MLSError::Cryptography(
                    "recovery Welcome must address one device".into(),
                ));
            };
            let recipient_ref_bytes = welcome_recipient.new_member().as_slice().to_vec();
            let (staged, attestation, ff03_ext) = stage_welcome_with_tree_and_ff03(
                &provider,
                welcome_bytes,
                oob_ratchet_tree.clone(),
                operation_secs,
            )?;
            let mut fulfiller_key = None;
            let mut leaf_dids = Vec::new();
            let mut leaf_count_in_tree = 0u32;
            for member in staged.members() {
                leaf_count_in_tree = leaf_count_in_tree.saturating_add(1);
                let identity = member.credential.serialized_content();
                if let Ok((did, _)) = chat_wire::parse_scoped_credential_did_device(identity) {
                    if !is_channel {
                        candidate_dids.insert(did.clone(), ());
                    }
                    leaf_dids.push(did);
                }
                if identity == fulfiller_leaf.as_slice() {
                    fulfiller_key = Some(member.signature_key);
                }
            }
            let fulfiller_key =
                fulfiller_key.ok_or_else(|| refused("the fulfiller is no member of its group"))?;
            let from_fulfiller = staged.welcome_sender().is_ok_and(|sender| {
                sender.credential().serialized_content() == fulfiller_leaf.as_slice()
                    && sender.signature_key().as_slice() == fulfiller_key.as_slice()
            });
            (
                fulfiller_key,
                attestation.filter(|_| from_fulfiller),
                ff03_ext.filter(|_| from_fulfiller),
                leaf_dids,
                leaf_count_in_tree,
                recipient_ref_bytes,
            )
        };
        let mut peer_map: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
        for did in candidate_dids.keys() {
            let pairs = self
                .verify_peer_device_keys_via_pds(session_token, did)
                .await?;
            peer_map.insert(did.clone(), pairs);
        }
        if chat_wire::authorized_device_key(fulfiller_did, fulfiller_device, &peer_map)
            != Some(fulfiller_key.as_slice())
        {
            return Err(refused(
                "the fulfiller's leaf key is not its authorized key",
            ));
        }
        let (body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            signed,
            fulfillment_kind,
            &fulfiller_key,
        )?;
        let next = match fulfillment_kind {
            SignedMutationKind::LeafRecoveryFulfillment => chat_wire::fulfillment_welcome_next(
                &body,
                cid,
                welcome_bytes,
                &self.account_did,
                canonical_dev_id,
            )?,
            SignedMutationKind::BatchMembershipFulfillment => {
                let (next, _, _) =
                    catbird_mls::client::channel_scaling::verify_rebuilt_batch_welcome_components(
                        welcome_bytes,
                        &body,
                        cid,
                        &self.account_did,
                        canonical_dev_id,
                        Some(w_env),
                    )?;
                next
            }
            _ => return Err(refused("unsupported Welcome fulfillment kind")),
        };
        if let Some(own_raw) = db
            .backend()
            .get_account_meta(&chat_wire::own_leaf_recovery_key(cid))?
        {
            if let Ok(own) = serde_json::from_str::<Value>(&own_raw) {
                let prior = chat_wire::canonicalize_wire_coordinate(&body["prior"], None)?;
                if chat_wire::own_recovery_welcome_conflicts_for_kind(
                    &own,
                    &body,
                    &prior,
                    &recipient_ref_bytes,
                    is_channel,
                ) {
                    return Err(MLSError::Cryptography(
                        "recovery Welcome differs from this device's request".into(),
                    ));
                }
            }
        }
        let generation = next["generation"].as_i64().unwrap_or_default();
        if retired.is_some_and(|row| generation < row.generation) {
            return Err(refused("joins a generation before the retired one"));
        }
        let history_backup = attestation
            .as_deref()
            .and_then(|attestation| {
                chat_wire::attested_history_backup(attestation, cid, generation)
                    .ok()
                    .flatten()
            })
            .unwrap_or(false);
        let attested_invite_links = attestation.as_deref().and_then(|attestation| {
            chat_wire::attested_active_invite_links(attestation, cid, generation)
                .ok()
                .flatten()
        });
        let mut joined_member_count: Option<u32> = None;
        let mut joined_leaf_count: Option<u32> = Some(leaf_count_in_tree);
        let roster = match attestation.as_deref() {
            Some(att) => match chat_wire::attested_roster_hash(att, cid, generation) {
                Ok(Some(expected_hash)) => {
                    use subtle::ConstantTimeEq as _;
                    let complete = self
                        .fetch_complete_conversation_roster_with_signer(
                            session_token,
                            cid,
                            canonical_dev_id,
                            signer,
                        )
                        .await?;
                    if complete
                        .roster_hash
                        .as_slice()
                        .ct_eq(&expected_hash)
                        .unwrap_u8()
                        != 1
                    {
                        return Err(MLSError::Cryptography(
                            "O8: paginated getConversationRoster rosterHash differs from 0xFF01 attestation"
                                .into(),
                        ));
                    }
                    let verified_roster =
                        catbird_mls::client::channel_scaling::roster_value_from_paginated_participants(
                            &complete.participants,
                        )?;
                    if !std::iter::once(self.account_did.as_str())
                        .chain(leaf_dids.iter().map(String::as_str))
                        .all(|did| chat_wire::roster_active(Some(&verified_roster), did))
                    {
                        return Err(MLSError::Cryptography(
                            "O8: paginated roster is not consistent with joined MLS group leaves"
                                .into(),
                        ));
                    }
                    joined_member_count = Some(complete.member_count);
                    joined_leaf_count = Some(complete.leaf_count.max(leaf_count_in_tree));
                    Some(verified_roster)
                }
                Ok(None) => chat_wire::attested_roster(
                    att,
                    cid,
                    generation,
                    &self.account_did,
                    &leaf_dids,
                )
                .inspect_err(|error| {
                    tracing::warn!(conversation_id = cid, %error, "joining without a verified roster")
                })
                .ok(),
                Err(error) => {
                    tracing::warn!(conversation_id = cid, %error, "joining without a verified roster");
                    None
                }
            },
            None => {
                tracing::warn!(conversation_id = cid, "joining without a verified roster");
                None
            }
        };
        // A retired row keeps its pinned sequencer: the `I13` trust anchor no view replaces.
        let sequencer_did = retired
            .map(|row| row.sequencer_did.as_str())
            .filter(|pinned| !pinned.is_empty())
            .unwrap_or(sequencer_did);
        self.verify_control_entry_receipt(
            session_token,
            sequencer_did,
            cid,
            entry,
            &body,
            &request_digest,
        )
        .await?;
        db.write_tx(|tx| {
            // Workstream C `C-Q1` (`openmls#2316`): stage final Welcome adoption strictly inside a
            // copy-on-write `KvWriteOverlay`, committing the `KvWriteBatch` to OPFS SQLite ONLY
            // after staging, `into_group`, `I4` / scheduled `D-1`, coordinate, metadata, and
            // two-way workspace-binding checks succeed.
            let overlay = KvWriteOverlay::new(tx);
            let (
                group_id,
                group_epoch,
                title,
                decrypted_binding,
                metadata_row_opt,
                channel_d1_state,
            ) = {
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
                if let Some(old_row) = retired {
                    if let Some(mut old_group) =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_row.group_id))
                            .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
                    {
                        old_group.delete(provider.storage()).map_err(|e| {
                            MLSError::Internal(format!("delete retired group: {e:?}"))
                        })?;
                    }
                }
                let (staged, _) = stage_welcome_with_tree(
                    &provider,
                    welcome_bytes,
                    oob_ratchet_tree.clone(),
                    operation_secs,
                )?;
                let sender = staged
                    .welcome_sender()
                    .map_err(|e| MLSError::Cryptography(format!("welcome_sender: {e:?}")))?;
                chat_wire::verify_leaf_pds_map_i4(
                    sender.credential().serialized_content(),
                    sender.signature_key().as_slice(),
                    &peer_map,
                )?;
                let mut group = staged
                    .into_group(&provider)
                    .map_err(|e| MLSError::Cryptography(format!("into_group: {e:?}")))?;
                let mut channel_d1_state = is_channel.then(
                    catbird_mls::client::channel_scaling::ChannelD1VerificationState::default,
                );
                for m in group.members() {
                    let cred_pair = chat_wire::parse_scoped_credential_did_device(
                        m.credential.serialized_content(),
                    )
                    .ok();
                    let sync_required = !is_channel
                        || cred_pair.as_ref().is_some_and(|(leaf_did, leaf_dev)| {
                            *leaf_did == self.account_did
                                || (*leaf_did == fulfiller_did && *leaf_dev == fulfiller_device)
                                || (Some(leaf_did.as_str()) == metadata_author_did
                                    && metadata_author_device.is_none_or(|d| d == leaf_dev))
                        });
                    if sync_required {
                        chat_wire::verify_leaf_pds_map_i4(
                            m.credential.serialized_content(),
                            m.signature_key.as_slice(),
                            &peer_map,
                        )?;
                        if let (Some(ref mut d1), Some((leaf_did, leaf_dev))) =
                            (&mut channel_d1_state, &cred_pair)
                        {
                            d1.upsert_leaf(
                                leaf_did,
                                leaf_dev,
                                m.signature_key.as_slice(),
                                catbird_mls::client::channel_scaling::ChannelD1LeafStatus::Verified,
                                ts,
                            );
                        }
                    } else if let (Some(ref mut d1), Some((leaf_did, leaf_dev))) =
                        (&mut channel_d1_state, &cred_pair)
                    {
                        d1.upsert_leaf(
                            leaf_did,
                            leaf_dev,
                            m.signature_key.as_slice(),
                            catbird_mls::client::channel_scaling::ChannelD1LeafStatus::Pending,
                            ts,
                        );
                    }
                }
                chat_wire::require_coordinate_names_group(&next, &group, &provider)?;
                let snapshot = &body["metadataSnapshot"];
                let mut title = None;
                let mut decrypted_binding: Option<catbird_mls::metadata::WorkspaceBinding> = None;
                let mut decrypted_role_at_origin: Option<String> = None;
                let mut metadata_decrypted = false;
                let mut metadata_row_opt = None;
                if let Some((m_epoch, m_ver, meta)) =
                    chat_wire::try_decrypt_group_metadata_snapshot(&mut group, &provider, snapshot)
                {
                    metadata_decrypted = true;
                    let role_at_origin = chat_wire::metadata_snapshot_role_at_origin(snapshot);
                    decrypted_role_at_origin = role_at_origin.map(str::to_owned);
                    if let Some(ref binding) = meta.workspace_binding {
                        catbird_mls::metadata::validate_workspace_binding(binding)?;
                        if role_at_origin != Some("admin") {
                            return Err(MLSError::NotAuthorized {
                                reason: format!(
                                    "UnverifiedWorkspaceBinding: Welcome metadata workspaceBinding authored by non-admin role `{}`",
                                    role_at_origin.unwrap_or("<missing>")
                                ),
                            });
                        }
                    }
                    decrypted_binding = meta.workspace_binding.clone();
                    let row = chat_wire::group_metadata_row_from_v1(cid, m_ver, m_epoch, &meta, ts)?;
                    title = row.title.clone();
                    metadata_row_opt = Some(row);
                }
                let expected_key = format!("expected_channel_binding:{cid}");
                if let Some(expected_raw) = tx.get_account_meta(&expected_key)? {
                    if !metadata_decrypted {
                        return Err(MLSError::NotAuthorized {
                            reason: "UnverifiedWorkspaceBinding: Welcome omitted or failed to decrypt group metadata required to verify workspaceBinding".into(),
                        });
                    }
                    let expected_val: Value = serde_json::from_str(&expected_raw)?;
                    let exp_group_did = expected_val["groupDid"].as_str().unwrap_or_default();
                    let exp_space_uri =
                        expected_val["channelSpaceUri"].as_str().unwrap_or_default();
                    let exp_rkey = expected_val["channelRkey"].as_str().unwrap_or_default();
                    let exp_seq_did = expected_val["sequencerDid"].as_str().unwrap_or_default();
                    let status = catbird_mls::metadata::verify_two_way_workspace_binding(
                        cid,
                        sequencer_did,
                        decrypted_binding.as_ref(),
                        decrypted_role_at_origin.as_deref(),
                        catbird_mls::metadata::WorkspaceSpaceRecordObservation::Found {
                            group_did: exp_group_did,
                            channel_space_uri: exp_space_uri,
                            channel_rkey: exp_rkey,
                            record_conversation_id: cid,
                            record_sequencer_did: exp_seq_did,
                        },
                    );
                    if let catbird_mls::metadata::WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                        reason,
                    } = status
                    {
                        return Err(MLSError::NotAuthorized {
                            reason: format!("UnverifiedWorkspaceBinding: {reason}"),
                        });
                    }
                }
                (
                    group.group_id().as_slice().to_vec(),
                    group.epoch().as_u64() as i64,
                    title,
                    decrypted_binding,
                    metadata_row_opt,
                    channel_d1_state,
                )
            };
            // All Welcome staging, I4/D-1, coordinate, and two-way binding checks passed:
            // atomically commit the OpenMLS KV overlay now.
            overlay.into_batch().apply(tx)?;
            wasm_archive_policy::accept_recovery_attestation(
                tx,
                cid,
                transition_seq,
                history_backup,
                ts,
            )?;
            if let Some(row) = metadata_row_opt {
                tx.upsert_group_metadata(&row)?;
                tx.put_account_meta(
                    &format!("metadata_snapshot_json:{cid}"),
                    &body["metadataSnapshot"].to_string(),
                    ts,
                )?;
            }
            let expected_key = format!("expected_channel_binding:{cid}");
            if tx.get_account_meta(&expected_key)?.is_some() {
                tx.delete_account_meta(&expected_key)?;
            }
            if let Some(ref d1) = channel_d1_state {
                tx.put_account_meta(
                    &catbird_mls::client::channel_scaling::channel_d1_state_key(cid),
                    &serde_json::to_string(d1)?,
                    ts,
                )?;
            }
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group_id.clone(),
                generation,
                epoch: group_epoch,
                last_seq: transition_seq,
                sequencer_did: sequencer_did.to_string(),
                space_uri: Some(crate::wasm_client::conversation_space_uri(
                    sequencer_did,
                    cid,
                    generation,
                )),
                title,
                unread_count: retired.map_or(0, |row| row.unread_count),
                updated_at_ms: ts,
            })?;
            match &roster {
                Some(roster) => store_roster(tx, cid, roster, ts)?,
                None => clear_roster_baseline(tx, cid)?,
            }
            let is_channel_convo = is_channel
                || decrypted_binding.is_some()
                || tx
                    .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                    .is_some_and(|k| k == "channel");
            if is_channel_convo {
                tx.put_account_meta(
                    &crate::security_policy::conversation_kind_key(cid),
                    "channel",
                    ts,
                )?;
                let ff01_era = attestation.as_deref().and_then(|att| {
                    chat_wire::attested_channel_era(att, cid, generation)
                        .ok()
                        .flatten()
                });
                let has_sibling_add_or_replace = body
                    .pointer("/manifest/leafChanges")
                    .and_then(Value::as_array)
                    .is_some_and(|changes| {
                        changes.iter().any(|ch| {
                            ch.get("$type").and_then(Value::as_str)
                                == Some("blue.catbird.chat.defs#removeLeaf")
                        })
                    });
                let has_join_add = !has_sibling_add_or_replace
                    && (ff03_transfer_bytes.is_some()
                        || fulfillment_kind == SignedMutationKind::BatchMembershipFulfillment
                        || body.get("recoveryRequestId").is_some());
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
                if let Ok(Some(joined_group)) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&group_id))
                {
                    crate::wasm_channel_archive::ingest_channel_welcome_archive_state_tx(
                        tx,
                        &joined_group,
                        &provider,
                        cid,
                        generation.max(0) as u64,
                        transition_seq,
                        decrypted_binding.as_ref().map(|b| b.history_policy),
                        has_join_add,
                        has_sibling_add_or_replace,
                        ff01_era.as_ref(),
                        ff03_transfer_bytes.as_deref(),
                        &self.account_did,
                        ts,
                    )?;
                }
                if let Some(ref roster) = roster {
                    record_roster_roles_in_timeline(tx, cid, transition_seq, roster, ts)?;
                }
                if let Some(mc) = joined_member_count {
                    tx.put_account_meta(
                        &catbird_mls::client::channel_scaling::channel_member_count_key(cid),
                        &mc.to_string(),
                        ts,
                    )?;
                }
                if let Some(lc) = joined_leaf_count {
                    tx.put_account_meta(
                        &catbird_mls::client::channel_scaling::channel_leaf_count_key(cid),
                        &lc.to_string(),
                        ts,
                    )?;
                }
                // Schedule 24h jittered join self-update (`Spec §6.3 #4`).
                let join_delay = catbird_mls::client::channel_scaling::compute_join_self_update_delay_ms(
                    cid,
                    generation,
                    canonical_dev_id,
                );
                tx.put_account_meta(
                    &catbird_mls::client::channel_scaling::channel_join_self_update_due_key(
                        cid, generation,
                    ),
                    &ts.saturating_add(join_delay).to_string(),
                    ts,
                )?;
                tx.put_account_meta(
                    &catbird_mls::client::channel_scaling::channel_last_path_update_ms_key(cid),
                    &ts.to_string(),
                    ts,
                )?;
                tx.put_account_meta(
                    &catbird_mls::client::channel_scaling::channel_own_sent_since_update_key(cid),
                    "0",
                    ts,
                )?;
            }
            if let Some(ref binding) = decrypted_binding {
                record_post_policy_in_timeline(tx, cid, transition_seq, binding.post_policy, ts)?;
            }
            let invite_link_baseline = VerifiedInviteLinkTable::from_baseline(
                attested_invite_links.clone().unwrap_or_default(),
            )?;
            store_invite_links(tx, cid, &invite_link_baseline, ts)?;
            // The fulfillment answered this device's own request.
            tx.delete_account_meta(&chat_wire::own_leaf_recovery_key(cid))?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next.to_string(), ts)
        })?;
        if let Some(old_row) = retired {
            self.evict_epoch_roster_cache(&old_row.group_id);
        }
        Ok(next)
    }

    /// Fulfills at most one leaf recovery of `cid` per pass: the oldest that
    /// `getConversationState.pendingLeafRecoveryRequests` lists and this device authorizes
    /// itself, and only while it is a current leaf of the active local group. A request is
    /// authorized by exactly one of:
    /// - the acceptance authorization this device stored for it
    ///   ([`chat_wire::leaf_recovery_authorization`]) when it verified that requester's
    ///   participant acceptance together with the invitation the acceptance names;
    /// - its `signedRequest`, verified under the PDS-authorized key of exactly the requester
    ///   device ([`chat_wire::leaf_recovery_request_authorization`]), signed at this device's
    ///   verified coordinate by a requester entitled to it there
    ///   ([`chat_wire::recovery_request_entitled`]).
    ///
    /// Any other request, one signed at another coordinate, and one whose requester is not
    /// entitled are skipped: no delivery service can make this device add a device. A
    /// `signedRequest` that does not verify, or a listed request, reservation or KeyPackage that
    /// is not exactly the authorized one ([`chat_wire::authorized_recovery_reservation`],
    /// [`chat_wire::require_recovery_key_package`]), is an error before any effect.
    ///
    /// An `add` commits an Add of the KeyPackage; a `replace` removes the requester device's
    /// exact leaf and adds the KeyPackage in one Commit. When this device holds a verified
    /// roster, the Welcome's GroupInfo attests it to the joiner
    /// ([`chat_wire::recovery_attestation_extension`]). The Commit is journaled before HTTP
    /// ([`Self::submit_own_commit`]).
    ///
    /// Consume-once: a request is bound to exactly the coordinate it was signed (or accepted)
    /// at, and every transition, this fulfillment included, moves the conversation past that
    /// coordinate, so no request ever matches twice. An acceptance authorization bound to any
    /// other coordinate is dropped, and this device's verified answer consumes it.
    pub(crate) async fn fulfill_leaf_recovery(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
    ) -> Result<u32, MLSError> {
        let _guard = self.room_sync.acquire(cid).await;
        let (recovered, _) = self
            .fulfill_leaf_recovery_with_state(
                session_token,
                canonical_dev_id,
                signer,
                auth_gen,
                cid,
                None,
                None,
            )
            .await?;
        Ok(recovered)
    }

    pub(crate) async fn fulfill_approved_invite_request(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
        recovery_request_id: &str,
    ) -> Result<bool, MLSError> {
        let _guard = self.room_sync.acquire(cid).await;
        let (recovered, _) = self
            .fulfill_leaf_recovery_with_state(
                session_token,
                canonical_dev_id,
                signer,
                auth_gen,
                cid,
                None,
                Some(recovery_request_id),
            )
            .await?;
        Ok(recovered > 0)
    }

    #[allow(clippy::too_many_arguments)]
    async fn fulfill_leaf_recovery_with_state(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
        preloaded_state: Option<Value>,
        target_request_id: Option<&str>,
    ) -> Result<(u32, Option<Value>), MLSError> {
        // Channel scaling path (`Spec §6.3 #1–#3`): batch up to 64 recoveries/leaves per Commit,
        // strictly separating `joinAdd` from `add`/`replace`/`leave`, with deterministic jitter.
        if target_request_id.is_none()
            && self
                .require_db_mls()?
                .backend()
                .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                .as_deref()
                == Some("channel")
        {
            return self
                .fulfill_channel_membership_batches_with_state(
                    session_token,
                    canonical_dev_id,
                    signer,
                    auth_gen,
                    cid,
                    preloaded_state,
                )
                .await;
        }
        // Generation-scoped `joinAdd` fulfillments can burst (e.g. a group link shared in a
        // thread). Fulfill them sequentially so each Welcome carries the updated MLS tree,
        // bounded to 20 per sync pass so no single group starves others (`Spec §5.5`).
        const MAX_SEQUENTIAL_JOIN_ADDS: usize = 20;
        let mut total_fulfilled = 0u32;
        let mut next_state = preloaded_state;
        let mut last_unused_state = None;
        for step in 0..MAX_SEQUENTIAL_JOIN_ADDS {
            let (count, hit_stale_join_add, remaining_state) = self
                .fulfill_single_leaf_recovery_with_state(
                    session_token,
                    canonical_dev_id,
                    signer,
                    auth_gen,
                    cid,
                    next_state.take(),
                    target_request_id,
                )
                .await?;
            total_fulfilled = total_fulfilled.saturating_add(count);
            last_unused_state = remaining_state;
            if target_request_id.is_some() && count > 0 {
                break;
            }
            let has_more_join_adds = !stored_invite_links(self.require_db_mls()?.backend(), cid)?
                .pending_join_adds
                .is_empty();
            if !has_more_join_adds {
                break;
            }
            if count == 0 {
                if hit_stale_join_add && step + 1 < MAX_SEQUENTIAL_JOIN_ADDS {
                    if let Some(convo) = self.require_db_mls()?.backend().get_conversation(cid)? {
                        let (_, refreshed_state) = self
                            .read_room_entries_locked(
                                session_token,
                                canonical_dev_id,
                                signer,
                                &convo,
                            )
                            .await?;
                        next_state = refreshed_state;
                        continue;
                    }
                }
                break;
            }
        }
        Ok((total_fulfilled, last_unused_state))
    }

    async fn fetch_verified_mailbox_keys_chain_wasm(
        &self,
        session_token: &str,
        target_did: &str,
        tip_epoch: u64,
        inline_tip_car: Option<&[u8]>,
    ) -> Result<(Vec<labyrinth_protocol::EpochPublicHeader>, u64), MLSError> {
        const COLLECTION: &str = "blue.catbird.partridge.mailboxKeys";
        const MAX_CHAIN_EPOCHS: usize = 64;
        let max_car_bytes = catbird_mls::labyrinth::repo_proof::MAX_CAR_ARCHIVE_BYTES;
        let resolved_doc = self
            .resolve_did_document(session_token, target_did)
            .await?
            .ok_or_else(|| {
                MLSError::Cryptography(format!("S2b missing DID document for `{target_did}`"))
            })?;
        let parsed_doc =
            atproto_spaces::did_resolver::DidDocument::parse_json(target_did, &resolved_doc)
                .map_err(|e| {
                    MLSError::Cryptography(format!(
                        "S2b malformed DID document for `{target_did}`: {e}"
                    ))
                })?;
        let pds_endpoint = parsed_doc
            .pds_endpoint()
            .map_err(|e| {
                MLSError::Cryptography(format!(
                    "S2b missing PDS endpoint in DID document for `{target_did}`: {e}"
                ))
            })?
            .to_owned();
        let atproto_key = parsed_doc.atproto_key.ok_or_else(|| {
            MLSError::Cryptography(format!(
                "S2b missing #atproto key in DID document for `{target_did}`"
            ))
        })?;

        let tip_rkey = format!("{tip_epoch:012}");
        let tip_header = if let Some(inline) = inline_tip_car {
            let decoded = match chat_wire::decode_verified_car_mailbox_keys_header(
                inline,
                target_did,
                &tip_rkey,
                &atproto_key,
            ) {
                Ok(Some(found)) => Some(found),
                _ => chat_wire::decode_verified_car_mailbox_keys_header(
                    inline,
                    target_did,
                    "self",
                    &atproto_key,
                )?,
            };
            let Some((header, commit_rev)) = decoded else {
                return Err(MLSError::Cryptography(
                    "S2b inline mailboxKeysProof excluded tip epoch".into(),
                ));
            };
            self.observe_pds_repo_rev_floor_wasm(
                target_did,
                &commit_rev,
                &format!("mailboxKeys `{target_did}/{tip_rkey}`"),
            )?;
            header
        } else {
            let mut found = None;
            for rkey in [tip_rkey.as_str(), "self"] {
                if let Ok(car) = self
                    .fetch_pds_record_car_wasm(
                        &pds_endpoint,
                        target_did,
                        COLLECTION,
                        rkey,
                        max_car_bytes,
                    )
                    .await
                {
                    if let Some((header, commit_rev)) =
                        chat_wire::decode_verified_car_mailbox_keys_header(
                            &car,
                            target_did,
                            rkey,
                            &atproto_key,
                        )?
                    {
                        self.observe_pds_repo_rev_floor_wasm(
                            target_did,
                            &commit_rev,
                            &format!("mailboxKeys `{target_did}/{rkey}`"),
                        )?;
                        found = Some(header);
                        break;
                    }
                }
            }
            found.ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "S2b mailboxKeys epoch {tip_epoch} absent on PDS for `{target_did}`"
                ))
            })?
        };

        let mut chain = vec![tip_header];
        let mut cursor = tip_epoch;
        while chain.len() < MAX_CHAIN_EPOCHS {
            let last = chain.last().expect("non-empty chain");
            if last.is_genesis() {
                break;
            }
            let Some(prev_seq) = cursor.checked_sub(1) else {
                break;
            };
            let prev_rkey = format!("{prev_seq:012}");
            let car = self
                .fetch_pds_record_car_wasm(
                    &pds_endpoint,
                    target_did,
                    COLLECTION,
                    &prev_rkey,
                    max_car_bytes,
                )
                .await?;
            let Some((prev_header, commit_rev)) =
                chat_wire::decode_verified_car_mailbox_keys_header(
                    &car,
                    target_did,
                    &prev_rkey,
                    &atproto_key,
                )?
            else {
                return Err(MLSError::Cryptography(format!(
                    "S2b missing predecessor mailboxKeys epoch {prev_seq} for `{target_did}`"
                )));
            };
            self.observe_pds_repo_rev_floor_wasm(
                target_did,
                &commit_rev,
                &format!("mailboxKeys `{target_did}/{prev_rkey}`"),
            )?;
            chain.push(prev_header);
            cursor = prev_seq;
        }
        chain.reverse();
        let floor_seq = chain.first().map(|h| h.seq).unwrap_or(0);
        Ok((chain, floor_seq))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn verify_leaf_recovery_admission_proof_wasm(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        authorization: &Value,
        requester_did: &str,
        requester_device_id: &str,
        requester_key: &[u8],
        group_leaves_with_keys: &[(String, String, [u8; 32])],
    ) -> Result<Option<bool>, MLSError> {
        // Returns Ok(None) when absent, Ok(Some(false)) for valid SiblingLeafApproval,
        // Ok(Some(true)) for valid RecoveryChainProof.
        let Some(proof) = authorization.get("admissionProof").filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let req_pk: [u8; 32] = requester_key.try_into().map_err(|_| {
            MLSError::Cryptography("admissionProof requester key must be 32 bytes".into())
        })?;
        match proof.get("$type").and_then(Value::as_str) {
            Some("blue.catbird.chat.defs#siblingLeafApproval") => {
                let auth_gen = authorization["authGeneration"].as_i64().unwrap_or(0);
                chat_wire::verify_sibling_leaf_approval(
                    proof,
                    requester_did,
                    requester_device_id,
                    &req_pk,
                    auth_gen,
                    group_leaves_with_keys,
                )?;
                Ok(Some(false))
            }
            Some("blue.catbird.chat.defs#recoveryChainProof") => {
                let (epoch_number, _, _, inline_car) =
                    chat_wire::parse_recovery_chain_proof_wire(proof)?;
                let (chain, floor_seq) = self
                    .fetch_verified_mailbox_keys_chain_wasm(
                        session_token,
                        requester_did,
                        epoch_number,
                        inline_car.as_deref(),
                    )
                    .await?;
                let anchor_key = chat_wire::partridge_epoch_anchor_key(requester_did);
                let db = self.require_db_mls()?;
                let pinned_anchor = db
                    .backend()
                    .get_account_meta(&anchor_key)?
                    .and_then(|raw| chat_wire::decode_partridge_epoch_anchor(&raw));
                let mut trusted_ancestor_keys = Vec::new();
                if requester_did == self.account_did {
                    for (leaf_did, leaf_dev, leaf_pk) in group_leaves_with_keys {
                        if leaf_did != requester_did
                            || leaf_dev == requester_device_id
                            || *leaf_pk == req_pk
                        {
                            continue;
                        }
                        if leaf_dev == canonical_dev_id {
                            trusted_ancestor_keys.push(*leaf_pk);
                        } else {
                            let pk_hex = hex::encode(leaf_pk);
                            if db
                                .backend()
                                .get_account_meta(&format!("recognized_own_device:{leaf_dev}"))?
                                .is_some_and(|stored| stored.eq_ignore_ascii_case(&pk_hex))
                            {
                                trusted_ancestor_keys.push(*leaf_pk);
                            }
                        }
                    }
                } else {
                    for (leaf_did, leaf_dev, leaf_pk) in group_leaves_with_keys {
                        if leaf_did == requester_did
                            && leaf_dev != requester_device_id
                            && *leaf_pk != req_pk
                        {
                            trusted_ancestor_keys.push(*leaf_pk);
                        }
                    }
                }
                let verified = chat_wire::verify_recovery_chain_proof_anchored(
                    proof,
                    requester_did,
                    requester_device_id,
                    &req_pk,
                    &chain,
                    floor_seq,
                    pinned_anchor,
                    &trusted_ancestor_keys,
                )?;
                if pinned_anchor.is_none_or(|(pin_seq, _)| verified.latest.seq > pin_seq) {
                    let encoded = chat_wire::encode_partridge_epoch_anchor(
                        verified.latest.seq,
                        &verified.latest.head,
                    );
                    db.write_tx(|tx| tx.put_account_meta(&anchor_key, &encoded, now_ms()))?;
                }
                Ok(Some(true))
            }
            other => Err(MLSError::Cryptography(format!(
                "unsupported admissionProof $type: {other:?}"
            ))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn fulfill_single_leaf_recovery_with_state(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
        preloaded_state: Option<Value>,
        target_request_id: Option<&str>,
    ) -> Result<(u32, bool, Option<Value>), MLSError> {
        let refused = |what: &str| MLSError::Cryptography(format!("leaf recovery: {what}"));
        let db = self.require_db_mls()?;
        let authorization_key = chat_wire::leaf_recovery_authorization_key(cid);
        let closed = self.is_conversation_closed(cid)?;
        let local = self.local_coordinates(cid)?;
        let mut acceptance = None;
        if let Some(stored) = db.backend().get_account_meta(&authorization_key)? {
            let authorization: Value = serde_json::from_str(&stored)?;
            let bound = chat_wire::canonicalize_wire_coordinate(
                &authorization["boundCoordinate"],
                Some(cid),
            )?;
            if closed || local.as_ref() != Some(&bound) {
                // A later step superseded it: it can never apply again.
                db.write_tx(|tx| tx.delete_account_meta(&authorization_key))?;
            } else {
                acceptance = Some(authorization);
            }
        }
        let (Some(prior_coords), Some(convo)) = (
            local.filter(|_| !closed),
            db.backend().get_conversation(cid)?,
        ) else {
            return Ok((0, false, preloaded_state));
        };
        let prior_generation = prior_coords["generation"].as_i64().unwrap_or(-1);
        // `(did, device)` and `(did, device, sig_key)` of every current leaf of the active local group.
        let epoch_roster = self.cached_epoch_roster(&convo.group_id, convo.epoch)?;
        let leaves = epoch_roster.leaves;
        let leaves_with_keys = epoch_roster.leaves_with_keys;
        if !leaves
            .iter()
            .any(|(did, device)| *did == self.account_did && device == canonical_dev_id)
        {
            return Ok((0, false, preloaded_state));
        }
        let convo_uuid = uuid::Uuid::parse_str(cid)
            .map_err(|e| MLSError::invalid_input(format!("conversation id: {e}")))?;
        let resp = match preloaded_state {
            Some(resp) => resp,
            None => match self
                .ds_signed_get(
                    session_token,
                    canonical_dev_id,
                    "blue.catbird.chat.getConversationState",
                    &[("actorDeviceId", canonical_dev_id), ("conversationId", cid)],
                    signer,
                )
                .await
            {
                Ok(resp) => resp,
                // A removed device is no current leaf and owes no fulfillment; its removal still
                // arrives through `getEntries`.
                Err(error) if is_removal_refusal(&error) => return Ok((0, false, None)),
                Err(error) => return Err(error),
            },
        };
        let roster = stored_roster(db.backend(), cid)?;
        let invite_links = stored_invite_links(db.backend(), cid)?;
        let requests = leaf_recovery_requests(&resp, target_request_id);
        let mut peer_map = BTreeMap::new();
        let mut cached_own_devices: Option<Value> = None;
        let mut found = None;
        for request in requests {
            if request["requesterDeviceStatus"].as_str() == Some("pending_approval")
                || request["deviceStatus"].as_str() == Some("pending_approval")
                || request["status"].as_str() == Some("pending_approval")
            {
                tracing::info!(
                    conversation_id = cid,
                    "leaf recovery: refusing pending_approval target device"
                );
                continue;
            }
            let is_join_add_kind = request["recoveryKind"].as_str() == Some("joinAdd");
            let verified_join_add = is_join_add_kind
                .then(|| {
                    request["recoveryRequestId"]
                        .as_str()
                        .and_then(|id| invite_links.pending_join_adds.get(id))
                })
                .flatten();
            if is_join_add_kind && verified_join_add.is_none() {
                tracing::info!(
                    conversation_id = cid,
                    "leaf recovery: skipping unverified joinAdd request without local O8 proof"
                );
                continue;
            }
            let accepted = (!is_join_add_kind)
                .then(|| {
                    acceptance.as_ref().filter(|authorization| {
                        authorization["recoveryRequestId"] == request["recoveryRequestId"]
                    })
                })
                .flatten();
            let authorization = if let Some(join_auth) = verified_join_add {
                let (Some(did), Some(device)) = (
                    request["requesterDid"].as_str(),
                    request["requesterDeviceId"].as_str(),
                ) else {
                    return Err(refused("the request names no requester device"));
                };
                if join_auth.bound_generation != prior_generation
                    || join_auth.requester_did != did
                    || join_auth.requester_device_id != device
                    || (did == self.account_did && device == canonical_dev_id)
                {
                    tracing::info!(
                        conversation_id = cid,
                        "leaf recovery: skipping joinAdd outside current generation or own device"
                    );
                    continue;
                }
                if resp["state"]["leaves"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|leaf| {
                        leaf["userDid"].as_str() == Some(did)
                            && leaf["deviceId"].as_str() == Some(device)
                            && leaf["status"].as_str() == Some("pending_approval")
                    })
                {
                    tracing::info!(
                        conversation_id = cid,
                        "leaf recovery: refusing pending_approval leaf in state for joinAdd"
                    );
                    continue;
                }
                if leaves
                    .iter()
                    .any(|(leaf_did, leaf_dev)| leaf_did == did && leaf_dev == device)
                {
                    tracing::info!(
                        conversation_id = cid,
                        "leaf recovery: skipping joinAdd whose device already holds a leaf"
                    );
                    continue;
                }
                if let Some(ref verified_roster) = roster {
                    if !chat_wire::roster_active(Some(verified_roster), did) {
                        tracing::info!(
                            conversation_id = cid,
                            "leaf recovery: refusing joinAdd for non-active participant"
                        );
                        continue;
                    }
                }
                // Mandatory §5.5 OD-1A Check (a): before fulfilling ANY `joinAdd` on a
                // workspace-bound channel (or any `conversationKind == "channel"`), verify
                // live `org.atgrp.members` membership AND `org.atgrp.policy` read access on
                // `binding.channel_space_uri`. Fail closed on missing binding or read errors.
                let is_channel = db
                    .backend()
                    .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                    .is_some_and(|k| k == "channel");
                let channel_binding_ctx = match self.load_channel_binding_and_sequencer(cid) {
                    Ok((Some(binding), role_at_origin, seq_did)) => {
                        Some((binding, role_at_origin, seq_did))
                    }
                    Ok((None, _, _)) if is_channel => {
                        tracing::warn!(
                            conversation_id = cid,
                            requester_did = %did,
                            "§5.5 OD-1A: channel conversation missing workspaceBinding; failing closed on joinAdd fulfillment"
                        );
                        continue;
                    }
                    Ok((None, _, _)) => None,
                    Err(err) => {
                        tracing::warn!(
                            conversation_id = cid,
                            requester_did = %did,
                            %err,
                            "§5.5 OD-1A: failed to load channel binding; failing closed on joinAdd fulfillment"
                        );
                        continue;
                    }
                };
                if let Some((binding, role_at_origin, seq_did)) = channel_binding_ctx {
                    match self
                        .verify_workspace_join_add_admission(
                            &binding,
                            role_at_origin.as_deref(),
                            cid,
                            &seq_did,
                            did,
                        )
                        .await
                    {
                        catbird_mls::workspaces::JoinAddAdmissionDecision::Admitted { .. } => {}
                        catbird_mls::workspaces::JoinAddAdmissionDecision::Refused { reason } => {
                            tracing::warn!(
                                conversation_id = cid,
                                requester_did = %did,
                                %reason,
                                "§5.5 OD-1A: refusing workspace channel joinAdd fulfillment"
                            );
                            continue;
                        }
                    }
                }
                // `I4` (`ADR-009`): verify current PDS device key before authorizing Welcome.
                let _ = self
                    .pds_device_key(session_token, &mut peer_map, did, device)
                    .await?;
                chat_wire::join_add_authorization(join_auth)
            } else {
                match accepted {
                    Some(authorization) => authorization.clone(),
                    None if request["signedRequest"].is_null() => {
                        tracing::info!(
                            conversation_id = cid,
                            "leaf recovery: skipping a request nobody signed"
                        );
                        continue;
                    }
                    None => {
                        let (Some(did), Some(device)) = (
                            request["requesterDid"].as_str(),
                            request["requesterDeviceId"].as_str(),
                        ) else {
                            return Err(refused("the request names no requester device"));
                        };
                        if resp["state"]["leaves"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|leaf| {
                                leaf["userDid"].as_str() == Some(did)
                                    && leaf["deviceId"].as_str() == Some(device)
                                    && leaf["status"].as_str() == Some("pending_approval")
                            })
                        {
                            tracing::info!(
                                conversation_id = cid,
                                "leaf recovery: refusing pending_approval leaf in state"
                            );
                            continue;
                        }
                        // `I4` (`ADR-009`): the PDS-authorized key of exactly that device.
                        let key = self
                            .pds_device_key(session_token, &mut peer_map, did, device)
                            .await?;
                        // P0 S2b (closes WASM `pending_approval` gap, parity with native):
                        // For own-DID siblings, verify via `getOwnDevices` that the target
                        // device is `status == "active"`, `verificationTier == "verified"`,
                        // and has an identical public key on DS and PDS.
                        if did == self.account_did {
                            if cached_own_devices.is_none() {
                                cached_own_devices = Some(
                                    self.ds_signed_get(
                                        session_token,
                                        canonical_dev_id,
                                        "blue.catbird.chat.getOwnDevices",
                                        &[("actorDeviceId", canonical_dev_id), ("limit", "100")],
                                        signer,
                                    )
                                    .await?,
                                );
                            }
                            let items = cached_own_devices
                                .as_ref()
                                .and_then(|response| response.get("items"))
                                .and_then(Value::as_array)
                                .ok_or_else(|| refused("getOwnDevices returned no device list"))?;
                            let own_device = items
                                .iter()
                                .map(|item| item.get("device").unwrap_or(item))
                                .find(|candidate| candidate["deviceId"].as_str() == Some(device))
                                .ok_or_else(|| {
                                    refused("own requester absent from getOwnDevices")
                                })?;
                            if own_device["status"].as_str() != Some("active") {
                                return Err(refused("own requester is not active"));
                            }
                            if own_device["verificationTier"].as_str() != Some("verified") {
                                return Err(refused(
                                    "own requester verificationTier is not verified",
                                ));
                            }
                            if chat_wire::json_bytes(&own_device["signaturePublicKey"])? != key {
                                return Err(refused(
                                    "own requester key differs between PDS and home DS",
                                ));
                            }
                        }
                        let body = chat_wire::verify_signed_mutation_body(
                            &request["signedRequest"],
                            SignedMutationKind::LeafRecoveryRequest,
                            &key,
                        )?;
                        let authorization =
                            chat_wire::leaf_recovery_request_authorization(&body, cid)?;
                        if authorization["boundCoordinate"] != prior_coords {
                            tracing::info!(
                                conversation_id = cid,
                                "leaf recovery: skipping a request signed at another coordinate"
                            );
                            continue;
                        }
                        let verified_admission = self
                            .require_db_mls()?
                            .backend()
                            .get_account_meta(&chat_wire::verified_participant_admission_key(
                                cid, did,
                            ))?
                            .is_some();
                        let has_admission_proof_field = authorization
                            .get("admissionProof")
                            .is_some_and(|v| !v.is_null());
                        let verified_proof_is_chain = if authorization["recoveryKind"] == "add" {
                            match self
                                .verify_leaf_recovery_admission_proof_wasm(
                                    session_token,
                                    canonical_dev_id,
                                    &authorization,
                                    did,
                                    device,
                                    &key,
                                    &leaves_with_keys,
                                )
                                .await
                            {
                                Ok(res) => res,
                                Err(err) => {
                                    tracing::warn!(
                                        conversation_id = cid,
                                        requester_did = did,
                                        requester_device_id = device,
                                        error = %err,
                                        "P0 S2b: rejecting leaf recovery add with invalid admissionProof"
                                    );
                                    None
                                }
                            }
                        } else {
                            None
                        };
                        let prior_verified_zero_leaf_device = authorization["recoveryKind"]
                            == "add"
                            && !has_admission_proof_field
                            && verified_proof_is_chain.is_none()
                            && !leaves
                                .iter()
                                .any(|(leaf_did, leaf_dev)| leaf_did == did && leaf_dev == device)
                            && {
                                let req_key_id = derive_key_id(&key);
                                let expected_accept_binding = format!("{device}|{req_key_id}");
                                let expected_pk_hex = hex::encode(&key);
                                let backend = self.require_db_mls()?.backend();
                                let from_acceptance = backend
                                    .get_account_meta(&chat_wire::verified_admitted_device_key(
                                        cid, did,
                                    ))?
                                    .is_some_and(|v| v == expected_accept_binding);
                                let from_reset = backend
                                    .get_account_meta(&chat_wire::verified_reset_prior_leaf_key(
                                        cid,
                                        prior_generation,
                                        did,
                                        device,
                                    ))?
                                    .is_some_and(|v| v.eq_ignore_ascii_case(&expected_pk_hex));
                                from_acceptance || from_reset
                            };
                        let admission_proof_verified =
                            verified_proof_is_chain.is_some() || prior_verified_zero_leaf_device;
                        let own_sibling_ok =
                            if did == self.account_did && authorization["recoveryKind"] == "add" {
                                let expected_hex = hex::encode(&key);
                                let locally_recognized = self
                                    .require_db_mls()?
                                    .backend()
                                    .get_account_meta(&format!("recognized_own_device:{device}"))?
                                    .is_some_and(|stored_hex| {
                                        stored_hex.eq_ignore_ascii_case(&expected_hex)
                                    });
                                locally_recognized || verified_proof_is_chain == Some(true)
                            } else {
                                true
                            };
                        if !own_sibling_ok
                            || !chat_wire::recovery_request_entitled(
                                &authorization,
                                &leaves,
                                roster.as_ref(),
                                verified_admission,
                                admission_proof_verified,
                                &self.account_did,
                                canonical_dev_id,
                            )
                        {
                            tracing::info!(
                                conversation_id = cid,
                                "leaf recovery: skipping a request this device cannot entitle"
                            );
                            continue;
                        }
                        authorization
                    }
                }
            };
            let (kp_bytes, kp_ref) = chat_wire::authorized_recovery_reservation(
                &authorization,
                request,
                &resp["state"]["coordinates"],
                &prior_coords,
                cid,
            )?;
            found = Some((authorization, kp_bytes, kp_ref));
            break;
        }
        let Some((authorization, kp_bytes, kp_ref)) = found else {
            return Ok((0, false, Some(resp)));
        };
        let (Some(recovery_request_id), Some(target_did), Some(target_device_id)) = (
            authorization["recoveryRequestId"].as_str(),
            authorization["requesterDid"].as_str(),
            authorization["requesterDeviceId"].as_str(),
        ) else {
            return Err(refused("malformed authorization"));
        };
        // `I4` (`ADR-009`): the requester device's PDS-authorized key.
        let target_key = self
            .pds_device_key(session_token, &mut peer_map, target_did, target_device_id)
            .await?;
        let target_identity = format!("{target_did}#{target_device_id}");
        let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let prior_epoch = prior_coords["epoch"].as_u64().unwrap_or(0);
        let prior_gen = prior_coords["generation"].as_i64().unwrap_or(0);
        let prior_group_id = chat_wire::json_bytes(&prior_coords["groupId"])?;
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;
        let replace = authorization["recoveryKind"] == "replace";
        let history_backup = wasm_archive_policy::current_enabled(db.backend(), cid)?;
        let active_invite_links = stored_invite_links(db.backend(), cid)?.active_sorted();
        let attestation = chat_wire::recovery_attestation_extension_with_invite_links(
            cid,
            prior_gen,
            roster.as_ref(),
            history_backup,
            Some(&active_invite_links),
        )?;
        let transition_uuid = uuid::Uuid::new_v4();
        let transition_id = transition_uuid.to_string();
        let welcome_id = uuid::Uuid::new_v4().to_string();

        // Staged and merged over `KvWriteOverlay` before HTTP (`I6`), so a refusal or a lost
        // answer never forks the local OpenMLS epoch state.
        let overlay = KvWriteOverlay::new(db.backend());
        let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
        let MlsMessageBodyIn::KeyPackage(kp_in) = MlsMessageIn::tls_deserialize_exact(&kp_bytes)
            .map_err(|e| MLSError::Cryptography(format!("deserialize recovery KP: {e:?}")))?
            .extract()
        else {
            return Err(refused("reservation holds no KeyPackage"));
        };
        let operation_secs = now_ms().max(0) as u64 / 1000;
        let validated_kp = kp_in
            .validate_with_lifetime_policy(
                provider.crypto(),
                ProtocolVersion::Mls10,
                LeafNodeLifetimePolicy::VerifyAt(operation_secs),
            )
            .map_err(|e| MLSError::Cryptography(format!("validate recovery KP: {e:?}")))?;
        chat_wire::require_recovery_key_package(
            &authorization,
            &validated_kp,
            &kp_ref,
            &target_key,
            &provider,
        )?;
        let Some(mut group) =
            MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
        else {
            return Ok((0, false, Some(resp)));
        };
        // A newer peer Commit must be reconciled by `getEntries` before a request bound to its
        // MLS coordinate can be fulfilled.
        let (local_gch, local_ctag) =
            chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
        if !group.is_active()
            || convo.generation != prior_gen
            || convo.group_id != prior_group_id
            || group.epoch().as_u64() != prior_epoch
            || local_gch.as_slice() != prior_gch.as_slice()
            || local_ctag.as_slice() != prior_ctag.as_slice()
        {
            return Ok((0, false, Some(resp)));
        }
        // An add adds a device the tree does not hold; a replace removes the requester device's
        // one current leaf in the same Commit.
        let held: Vec<LeafNodeIndex> = group
            .members()
            .filter(|member| member.credential.serialized_content() == target_identity.as_bytes())
            .map(|member| member.index)
            .collect();
        if held.len() != usize::from(replace) {
            return Err(refused(if replace {
                "the requester device holds no leaf to replace"
            } else {
                "the requester device already holds a leaf"
            }));
        }
        let stage_ctx = CommitStageContext {
            conversation_id: cid,
            convo_uuid: &convo_uuid,
            group_id: &convo.group_id,
            transition_uuid: &transition_uuid,
            prior_gen,
            prior_sv,
            prior_epoch,
            prior_gch: &prior_gch,
            prior_ctag: &prior_ctag,
        };
        let staged = stage_mls_commit_in_overlay(
            db.backend(),
            &mut group,
            &provider,
            &stage_ctx,
            |group, provider| {
                let mut builder = group
                    .commit_builder()
                    .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(operation_secs))
                    .propose_removals(held)
                    .propose_adds([validated_kp])
                    .force_self_update(true)
                    .load_psks(provider.storage())
                    .map_err(|e| MLSError::Cryptography(format!("recovery commit: {e:?}")))?;
                builder = builder
                    .create_group_info_with_extensions([attestation])
                    .map_err(|e| MLSError::Cryptography(format!("recovery attestation: {e:?}")))?;
                let bundle = builder
                    .build(provider.rand(), provider.crypto(), signer, |_| true)
                    .map_err(|e| MLSError::Cryptography(format!("recovery commit: {e:?}")))?
                    .stage_commit(provider)
                    .map_err(|e| MLSError::Cryptography(format!("stage recovery commit: {e:?}")))?;
                let welcome_out = bundle
                    .to_welcome_msg()
                    .ok_or_else(|| refused("the Commit carries no Welcome"))?;
                let commit_out = bundle.into_commit();
                Ok((commit_out, Some(welcome_out)))
            },
        )?;
        drop(provider);
        let kv_batch = overlay.into_batch();
        let group_id = convo.group_id;
        let welcome_bytes = staged
            .welcome_bytes
            .as_deref()
            .ok_or_else(|| refused("the Commit carries no Welcome"))?;
        let manifest = json!({
            "participantChanges": [],
            "leafChanges": chat_wire::recovery_leaf_changes(&authorization, &kp_ref),
            "leafRecoveryRequestId": recovery_request_id,
            "welcomeBundle": {
                "welcomeId": welcome_id,
                "framing": "mlsMessage",
                "contentType": "welcome",
                "opaqueWelcome": { "$bytes": STANDARD.encode(welcome_bytes) },
                "sha256": STANDARD.encode(Sha256::digest(welcome_bytes)),
                "deliveries": [{
                    "recipientDid": target_did,
                    "recipientDeviceId": target_device_id,
                    "provenance": {
                        "recoveryRequestId": recovery_request_id,
                        "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
                    }
                }]
            }
        });
        // Journaled before HTTP; a lost answer leaves the staged epoch to this Commit's own echo
        // in sync.
        let (fulfill_body, pending) = build_commit_transition_envelope(CommitEnvelopeParams {
            conversation_id: cid,
            transition_id,
            group_id: &group_id,
            prior_gen,
            prior_sv,
            prior: prior_coords,
            actor_did: &self.account_did,
            actor_device_id: canonical_dev_id,
            signer_public_key: signer.public(),
            auth_gen,
            staged,
            kv_batch,
            spec: CommitTransitionSpec {
                body_type: "blue.catbird.chat.defs#leafRecoveryFulfillmentBody",
                signature_domain: "CATBIRD-CHAT-LEAF-RECOVERY-FULFILL\0",
                manifest,
                leave_request_id: None,
                recovery_request_id: Some(recovery_request_id.to_string()),
                removed_participant_did: None,
            },
        })?;
        match self
            .submit_own_commit(
                session_token,
                canonical_dev_id,
                auth_gen,
                signer,
                &fulfill_body,
                pending,
            )
            .await
        {
            Ok(_) => {
                if authorization["recoveryKind"] == "joinAdd" {
                    let ts = now_ms();
                    db.write_tx(|tx| consume_verified_join_add(tx, cid, recovery_request_id, ts))?;
                }
                Ok((1, false, None))
            }
            // A competing device fulfilled first or the epoch moved: for generation-scoped
            // `joinAdd`, tell the outer sequential loop to catch up entries and retry.
            Err(e) if is_terminal_refusal(&e) => {
                Ok((0, authorization["recoveryKind"] == "joinAdd", None))
            }
            Err(e) => Err(e),
        }
    }

    /// The sequencer's key for the exact retained method that signed `receipt` (`I13`, G3):
    /// the method its `kid` names, never a fixed generation. Resolved outside `write_tx` (`I6`).
    pub(crate) async fn receipt_key_for(
        &self,
        session_token: &str,
        sequencer_did: &str,
        receipt: &Value,
    ) -> Result<Vec<u8>, MLSError> {
        let kid = chat_wire::sequencer_receipt_kid(sequencer_did, receipt)?;
        self.fetch_sequencer_receipt_key_sec1(session_token, sequencer_did, kid)
            .await
    }
    pub(crate) async fn verify_control_entry_receipt(
        &self,
        session_token: &str,
        sequencer_did: &str,
        cid: &str,
        entry: &Value,
        verified_body: &Value,
        request_digest: &[u8; 32],
    ) -> Result<(), MLSError> {
        let entry_seq = entry["seq"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("control entry missing seq".into()))?;
        let entry_id = entry["entryId"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("control entry missing entryId".into()))?;
        let receipt = entry
            .get("sequencerReceipt")
            .filter(|receipt| receipt.is_object())
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "I13: control entry at seq {entry_seq} missing sequencerReceipt"
                ))
            })?;
        let is_redemption = verified_body.get("$type").and_then(Value::as_str)
            == Some("blue.catbird.chat.defs#inviteLinkRedemptionBody");
        let (commitment, coordinate) = if is_redemption {
            let next_coord = entry.get("next").ok_or_else(|| {
                MLSError::Cryptography(
                    "I13: inviteLinkRedemptionEntry missing next coordinates".into(),
                )
            })?;
            let commitment = invite_link::compute_invite_redeem_commitment_from_coordinate(
                request_digest,
                next_coord,
            )?;
            (commitment, next_coord.clone())
        } else {
            let coord = ["next", "successor", "retired", "prior"]
                .iter()
                .find_map(|field| verified_body.get(field))
                .cloned()
                .or_else(|| self.local_coordinates(cid).ok().flatten())
                .ok_or_else(|| {
                    MLSError::Cryptography("control entry has no receipt coordinate".into())
                })?;
            (*request_digest, coord)
        };
        let actor_did = verified_body["actorDid"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("control body missing actorDid".into()))?;
        let actor_device_id = verified_body["actorDeviceId"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("control body missing actorDeviceId".into()))?;
        let key = self
            .receipt_key_for(session_token, sequencer_did, receipt)
            .await?;
        chat_wire::verify_control_sequencer_receipt(
            receipt,
            &key,
            sequencer_did,
            cid,
            entry_id,
            entry_seq,
            actor_did,
            actor_device_id,
            &coordinate,
            &commitment,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_application_prior_or_flag_fork(
        &self,
        session_token: &str,
        cid: &str,
        entry_seq: i64,
        entry_id: &str,
        body: &Value,
        receipt: &Value,
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<(), MLSError> {
        let Some(local) = self.local_coordinates(cid)? else {
            return Ok(());
        };
        let prior = chat_wire::canonicalize_wire_coordinate(&body["prior"], Some(cid))?;
        let local_epoch = local["epoch"]
            .as_i64()
            .ok_or_else(|| MLSError::Internal("local coordinate missing epoch".into()))?;
        let prior_epoch = prior["epoch"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("application prior missing epoch".into()))?;
        if prior_epoch < local_epoch {
            return Ok(());
        }
        if prior_epoch > local_epoch || prior["generation"] != local["generation"] {
            return Err(MLSError::Cryptography(format!(
                "WrongEpoch: signed application prior is generation {}, epoch {}, local is generation {}, epoch {}",
                prior["generation"], prior_epoch, local["generation"], local_epoch
            )));
        }
        if chat_wire::json_bytes(&prior["groupContextHash"])?
            == chat_wire::json_bytes(&local["groupContextHash"])?
            && chat_wire::json_bytes(&prior["confirmationTag"])?
                == chat_wire::json_bytes(&local["confirmationTag"])?
        {
            return Ok(());
        }

        // Fork evidence is durable security state. Before any write, use the same current-leaf
        // lookup as control entries and authenticate the receipt under the method its own `kid`
        // names. PDS and receipt-key lookups deliberately do not populate their durable caches
        // on this path until the entry has met both conditions.
        let actor_did = body["actorDid"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("applicationSendBody missing actorDid".into()))?;
        let actor_device_id = body["actorDeviceId"].as_str().ok_or_else(|| {
            MLSError::Cryptography("applicationSendBody missing actorDeviceId".into())
        })?;
        let leaf_key = self.control_signer_key(
            cid,
            Some(actor_did),
            Some(actor_device_id),
            peer_map,
            canonical_dev_id,
            signer,
        )?;
        let message_id = body["messageId"].as_str().ok_or_else(|| {
            MLSError::Cryptography("applicationSendBody missing messageId".into())
        })?;
        let aad = canonical_application_aad_bytes(body.get("aad").ok_or_else(|| {
            MLSError::Cryptography("signed application body missing MLS AAD".into())
        })?)
        .map_err(|error| {
            MLSError::Cryptography(format!("invalid signed application AAD: {error}"))
        })?;
        let (commitment, attestation) =
            verify_application_aad_archive_evidence(&aad, cid, message_id)?;
        if attestation.sender_did != actor_did
            || attestation.sender_device_id != actor_device_id
            || attestation.sender_transport_public_key.as_slice() != leaf_key.as_slice()
        {
            return Err(MLSError::Cryptography(
                "fork evidence sender is not the authenticated current leaf".into(),
            ));
        }
        let convo = self
            .require_db_mls()?
            .backend()
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::group_not_found(cid))?;
        let kid = chat_wire::sequencer_receipt_kid(&convo.sequencer_did, receipt)?;
        let receipt_key = self
            .resolve_sequencer_receipt_key_sec1(session_token, &convo.sequencer_did, kid, false)
            .await?;
        let epoch = u64::try_from(prior_epoch)
            .map_err(|_| MLSError::Cryptography("application prior epoch is negative".into()))?;
        let (receipt_seq, receipt_generation, _) =
            chat_wire::parse_and_verify_i13_sequencer_receipt(
                receipt,
                &receipt_key,
                &convo.sequencer_did,
                cid,
                &convo.group_id,
                epoch,
                entry_id,
                message_id,
                &commitment,
                Some(&attestation),
            )?;
        if i64::try_from(receipt_seq).ok() != Some(entry_seq)
            || u64::try_from(convo.generation).ok() != Some(receipt_generation)
        {
            return Err(MLSError::Cryptography(
                "I13: fork evidence receipt position mismatch".into(),
            ));
        }

        // Known ceiling: today's application receipt does not sign the signed-request digest or
        // the prior hash/tag, so this authenticates the position, sender and archive commitment,
        // not the exact conflicting prior.
        let generation = local["generation"].as_i64().unwrap_or_default();
        let evidence = json!({
            "entrySeq": entry_seq,
            "generation": generation,
            "epoch": local_epoch,
            "localGroupContextHash": local["groupContextHash"],
            "localConfirmationTag": local["confirmationTag"],
            "signedPrior": prior,
        });
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::fork_detected_key(cid),
                &evidence.to_string(),
                now_ms(),
            )
        })?;
        Err(MLSError::ForkDetected {
            conversation_id: cid.to_owned(),
            generation,
            epoch: local_epoch,
        })
    }

    /// Whether `cid` is closed: its terminal marker, or retired coordinates.
    pub(crate) fn is_conversation_closed(&self, cid: &str) -> Result<bool, MLSError> {
        let backend = self.require_db_mls()?.backend();
        if backend
            .get_account_meta(&format!("conversation_closed:{cid}"))?
            .is_some_and(|marker| marker == "true")
        {
            return Ok(true);
        }
        Ok(backend
            .get_account_meta(&format!("conversation_coords:{cid}"))?
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .is_some_and(|coords| coords["lifecycle"] == "superseded"))
    }

    /// Terminal close, in one transaction: erase `cid`'s MLS group and every journal holding
    /// its staged epoch keys or plaintext (own Commit, close, application sends, staged opening,
    /// queued archive copies), write the terminal marker and, when given, the verified `retired`
    /// coordinate and the cursor onto `terminal_seq`. Messages and receipt-bound archive
    /// evidence stay.
    pub(crate) fn apply_terminal_close(
        &self,
        cid: &str,
        retired: Option<&Value>,
        terminal_seq: Option<i64>,
    ) -> Result<(), MLSError> {
        let ts = now_ms();
        let mut closed_group_id = None;
        self.require_db_mls()?.write_tx(|tx| {
            if let Some(mut convo) = tx.get_conversation(cid)? {
                closed_group_id = Some(convo.group_id.clone());
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
                if let Some(mut group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load closing group: {e:?}")))?
                {
                    group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete closing group: {e:?}")))?;
                }
                if let Some(seq) = terminal_seq {
                    convo.last_seq = convo.last_seq.max(seq);
                }
                convo.updated_at_ms = ts;
                tx.upsert_conversation(&convo)?;
            }
            prune_commit_transitions(tx, cid, 0, 0, true)?;
            remove_group_creation_journal(tx, cid)?;
            for key in [
                conversation_close_key(cid),
                format!("c33_pending_opening:{cid}"),
            ] {
                tx.delete_account_meta(&key)?;
            }
            let erase = |sql: &str, param: &str| {
                tx.exec_with_text_params(sql, &[(1, param)])
                    .map_err(|e| MLSError::Internal(format!("erase closed conversation: {e}")))
            };
            erase(
                "DELETE FROM account_meta WHERE substr(key, 1, length(?1)) = ?1",
                &pending_send_key(cid, ""),
            )?;
            erase(
                "DELETE FROM labyrinth_queue WHERE conversation_id = ?1",
                cid,
            )?;
            if let Some(retired) = retired {
                tx.put_account_meta(
                    &format!("conversation_coords:{cid}"),
                    &serde_json::to_string(retired)?,
                    ts,
                )?;
            }
            clear_invite_links(tx, cid)?;
            tx.put_account_meta(&format!("conversation_closed:{cid}"), "true", ts)
        })?;
        if let Some(gid) = closed_group_id {
            self.evict_epoch_roster_cache(&gid);
        }
        Ok(())
    }

    /// `cid`'s current coordinate as this device last verified and recorded it, canonical;
    /// `None` before any was recorded.
    pub(crate) fn local_coordinates(&self, cid: &str) -> Result<Option<Value>, MLSError> {
        stored_local_coordinates(self.require_db_mls()?.backend(), cid)
    }

    /// A participant device's verified reset activation `verified` of `cid`, sequenced at
    /// `reset_seq`, retires exactly this device's current state (`CHAT_PROTOCOL` §5, §6). Before
    /// any effect: it is not this device's own (this client never activates a reset); its
    /// `prior` is the recorded coordinate (`chat_wire::steps_from_local`: a replayed or reordered
    /// activation names a state this device already left) and names the active local MLS group
    /// at the local generation; `retired` steps it to superseded and `successor` opens the next
    /// generation (`chat_wire::reset_successor`); and its actor is an active admin by this
    /// device's verified roster (`chat_wire::require_active_admin`; with none recorded,
    /// [`MLSError::RosterUnverified`]): a participant's signature alone never resets. This
    /// device, an old-generation leaf and not the activator, then only closes, taking the
    /// activation manifest's participants as its verified roster
    /// ([`Self::apply_reset_retirement`]), and reads nothing past the reset.
    fn apply_reset_activation(
        &self,
        cid: &str,
        verified: &Value,
        reset_seq: i64,
        canonical_dev_id: &str,
    ) -> Result<(), MLSError> {
        let actor = verified["actorDid"].as_str().unwrap_or_default();
        if actor == self.account_did && verified["actorDeviceId"] == canonical_dev_id {
            return Err(MLSError::Cryptography(
                "reset activation: this device never activates a reset".into(),
            ));
        }
        let successor = chat_wire::reset_successor(verified, cid)?;
        chat_wire::steps_from_local(
            &verified["prior"],
            &verified["retired"],
            self.local_coordinates(cid)?.as_ref(),
            false,
            cid,
        )?;
        let prior = chat_wire::canonicalize_wire_coordinate(&verified["prior"], None)?;
        let db = self.require_db_mls()?;
        let convo = db
            .backend()
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::group_not_found(cid))?;
        let provider = db.openmls_provider()?;
        let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
            .map_err(|e| MLSError::Internal(format!("load reset group: {e:?}")))?
            .filter(MlsGroup::is_active)
            .ok_or_else(|| {
                MLSError::Cryptography(
                    "reset activation: no old-generation leaf here to retire".into(),
                )
            })?;
        if prior["generation"].as_i64() != Some(convo.generation) {
            return Err(MLSError::Cryptography(
                "reset activation: prior is not the local generation".into(),
            ));
        }
        chat_wire::require_coordinate_names_group(&prior, &group, &provider)?;
        chat_wire::require_active_admin(stored_roster(db.backend(), cid)?.as_ref(), actor, cid)?;
        let roster = chat_wire::roster_from_participants(&verified["manifest"]["participants"])?;
        let migration = catbird_mls::client::extract_reset_activation_migration(verified)?;
        self.apply_reset_retirement(cid, &successor, &roster, reset_seq, migration.as_ref())
    }

    /// A verified reset activation retires this device's old-generation leaf (`CHAT_PROTOCOL` §5
    /// and §6: every old leaf but the activator only closes, and recovers later through its own
    /// signed request). In one transaction the old MLS group, with its epoch secrets, and every
    /// own-Commit journal are erased; the conversation moves to the `successor` generation's
    /// group and coordinate at epoch 0, with its cursor at the reset and no group of that
    /// generation here; the activation manifest's `roster` replaces this device's verified
    /// roster; and any leaf-recovery authorization goes. Old-generation entries can no longer
    /// verify, and the conversation stays unsendable until a recovery Welcome of the successor
    /// adds this device.
    fn apply_reset_retirement(
        &self,
        cid: &str,
        successor: &Value,
        roster: &Value,
        reset_seq: i64,
        migration: Option<&catbird_mls::ResetSequencerMigration>,
    ) -> Result<(), MLSError> {
        let successor_group = chat_wire::json_bytes(&successor["groupId"])?;
        let generation = successor["generation"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("reset successor generation".into()))?;
        let ts = now_ms();
        let mut retired_group_id = None;
        self.require_db_mls()?.write_tx(|tx| {
            let mut convo = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            if convo.generation.checked_add(1) != Some(generation) {
                return Err(MLSError::Cryptography("reset: stale generation".into()));
            }
            if let Some(mig) = migration {
                let term_key = catbird_mls::client::sequencer_term_key(cid);
                let current_term = tx
                    .get_account_meta(&term_key)?
                    .unwrap_or_else(|| "0".into())
                    .parse::<i64>()
                    .map_err(|_| MLSError::Cryptography("reset: corrupt sequencer term".into()))?;
                if current_term < 0 || current_term.checked_add(1) != Some(mig.new_sequencer_term) {
                    return Err(MLSError::Cryptography(
                        "reset: invalid successor term".into(),
                    ));
                }
                convo.sequencer_did.clone_from(&mig.new_sequencer_did);
                tx.put_account_meta(&term_key, &mig.new_sequencer_term.to_string(), ts)?;
            }
            convo.space_uri = Some(crate::wasm_client::conversation_space_uri(
                &convo.sequencer_did,
                cid,
                generation,
            ));
            retired_group_id = Some(convo.group_id.clone());
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            if let Some(mut group) =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
            {
                let prior_leaves: Vec<(String, String, String)> = group
                    .members()
                    .filter_map(|m| {
                        let (leaf_did, leaf_dev) = chat_wire::parse_scoped_credential_did_device(
                            m.credential.serialized_content(),
                        )
                        .ok()?;
                        Some((leaf_did, leaf_dev, hex::encode(m.signature_key.as_slice())))
                    })
                    .collect();
                group
                    .delete(provider.storage())
                    .map_err(|e| MLSError::Internal(format!("delete retired group: {e:?}")))?;
                for (leaf_did, leaf_dev, pk_hex) in prior_leaves {
                    tx.put_account_meta(
                        &chat_wire::verified_reset_prior_leaf_key(
                            cid, generation, &leaf_did, &leaf_dev,
                        ),
                        &pk_hex,
                        ts,
                    )?;
                }
            }
            prune_commit_transitions(tx, cid, generation, 0, true)?;
            convo.group_id = successor_group;
            convo.generation = generation;
            convo.epoch = 0;
            convo.last_seq = convo.last_seq.max(reset_seq);
            convo.updated_at_ms = ts;
            tx.upsert_conversation(&convo)?;
            tx.put_account_meta(
                &format!("conversation_coords:{cid}"),
                &successor.to_string(),
                ts,
            )?;
            tx.put_account_meta(
                &crate::security_policy::conversation_kind_key(cid),
                "group",
                ts,
            )?;
            store_roster(tx, cid, roster, ts)?;
            clear_invite_links(tx, cid)?;
            tx.delete_account_meta(&chat_wire::leaf_recovery_authorization_key(cid))
        })?;
        if let Some(gid) = retired_group_id {
            self.evict_epoch_roster_cache(&gid);
        }
        Ok(())
    }

    fn deletion_local_device_keys(&self, cid: &str, did: &str, device_id: &str) -> Vec<Vec<u8>> {
        let mut conversation_ids = vec![cid.to_owned()];
        if let Ok(db) = self.require_db_mls() {
            if let Ok(conversations) = db.backend().all_conversation_ids() {
                conversation_ids.extend(conversations.into_iter().filter(|other| other != cid));
            }
        }
        let mut keys = Vec::new();
        for conversation_id in conversation_ids {
            let Ok(group) = self.control_group(&conversation_id) else {
                continue;
            };
            for member in group.members() {
                if chat_wire::parse_scoped_credential_did_device(
                    member.credential.serialized_content(),
                )
                .is_ok_and(|(leaf_did, leaf_device)| leaf_did == did && leaf_device == device_id)
                {
                    let key = member.signature_key.as_slice().to_vec();
                    if !keys.contains(&key) {
                        keys.push(key);
                    }
                }
            }
        }
        keys
    }

    fn store_unverified_account_deletion(
        &self,
        cid: &str,
        entry: &Value,
        deleted_did: &str,
        seq: i64,
        reason: UnverifiedDeletionReason,
        write: Option<&DeletionActorWrite>,
    ) -> Result<(), MLSError> {
        let recorded_at_ms = now_ms();
        let evidence = UnverifiedAccountDeletion {
            conversation_id: cid.to_owned(),
            deleted_did: deleted_did.to_owned(),
            seq,
            entry_id: entry["entryId"].as_str().unwrap_or_default().to_owned(),
            reason,
            operation_id: write.map(|actor| actor.operation_id.clone()),
            actor_device_id: write.map(|actor| actor.actor_device_id.clone()),
            entry: entry.clone(),
            recorded_at_ms,
        };
        let encoded = serde_json::to_vec(&evidence)
            .map_err(|error| MLSError::Internal(format!("encode deletion evidence: {error}")))?;
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_labyrinth_state(
                &deletion_authority::unverified_deletion_key(cid, deleted_did, seq),
                &encoded,
                recorded_at_ms,
            )
        })
    }

    pub(crate) async fn process_account_deletion_impl(
        &self,
        session_token: &str,
        cid: &str,
        sequencer_did: &str,
        entry: &Value,
        entry_seq: i64,
    ) -> Result<Option<UnverifiedDeletionReason>, MLSError> {
        self.process_account_deletion_with_persistence(
            session_token,
            cid,
            sequencer_did,
            entry,
            entry_seq,
            true,
        )
        .await
    }

    /// After repository signing-key rotation, accept a historical record only when the
    /// current key independently authenticates the exact same content-addressed record.
    async fn reanchor_deletion_record(
        &self,
        historical: &[u8],
        did: &str,
        collection: &str,
        device: &str,
        document: &[u8],
    ) -> Option<Vec<u8>> {
        let doc = atproto_spaces::did_resolver::DidDocument::parse_json(did, document).ok()?;
        let endpoint = doc.pds_endpoint().ok()?;
        let key = doc.atproto_key.as_ref()?;
        let current = self
            .fetch_pds_record_car_wasm(
                endpoint,
                did,
                collection,
                device,
                deletion_authority::MAX_REVOCATION_PROOF_BYTES,
            )
            .await
            .ok()?;
        let rev = catbird_mls::labyrinth::repo_proof::verify_reanchored_record(
            historical, &current, did, collection, device, key,
        )
        .ok()?;
        self.observe_pds_repo_rev_floor_wasm(did, &rev, collection)
            .ok()?;
        Some(current)
    }

    pub(crate) async fn process_account_deletion_with_persistence(
        &self,
        session_token: &str,
        cid: &str,
        sequencer_did: &str,
        entry: &Value,
        entry_seq: i64,
        persist: bool,
    ) -> Result<Option<UnverifiedDeletionReason>, MLSError> {
        let current = if let Some(key_id) =
            chat_wire::account_deleted_entry_key_id(cid, sequencer_did, entry)
        {
            let key = self
                .fetch_sequencer_receipt_key_sec1(session_token, sequencer_did, key_id)
                .await?;
            chat_wire::verify_account_deleted_entry_signature(cid, sequencer_did, entry, &key)
        } else {
            None
        };
        let Some((deleted_did, seq)) = current else {
            let named = entry["conversationId"].as_str().unwrap_or_default();
            let elsewhere = if !named.is_empty() && named != cid {
                if let Some(key_id) =
                    chat_wire::account_deleted_entry_key_id(named, sequencer_did, entry)
                {
                    let key = self
                        .fetch_sequencer_receipt_key_sec1(session_token, sequencer_did, key_id)
                        .await?;
                    chat_wire::verify_account_deleted_entry_signature(
                        named,
                        sequencer_did,
                        entry,
                        &key,
                    )
                    .is_some()
                } else {
                    false
                }
            } else {
                false
            };
            let reason = if elsewhere {
                UnverifiedDeletionReason::OtherConversation
            } else {
                UnverifiedDeletionReason::SequencerUnverified
            };
            let deleted_did = entry["deletedDid"].as_str().unwrap_or_default();
            let seq = entry["seq"].as_i64().unwrap_or(entry_seq);
            let write = deletion_authority::parse_actor_write(entry).ok();
            if persist {
                self.store_unverified_account_deletion(
                    cid,
                    entry,
                    deleted_did,
                    seq,
                    reason,
                    write.as_ref(),
                )?;
            }
            return Ok(Some(reason));
        };

        let write = match deletion_authority::parse_actor_write(entry) {
            Ok(write) => write,
            Err(reason) => {
                if persist {
                    self.store_unverified_account_deletion(
                        cid,
                        entry,
                        &deleted_did,
                        seq,
                        reason,
                        None,
                    )?;
                }
                return Ok(Some(reason));
            }
        };
        let reason_opt = if !deletion_authority::sequenced_at_ms(entry).is_some_and(
            |sequenced_at| deletion_authority::signed_before_sequenced(&write, sequenced_at),
        ) {
            Some(UnverifiedDeletionReason::SignedAfterSequenced)
        } else {
            let mut keys =
                self.deletion_local_device_keys(cid, &deleted_did, &write.actor_device_id);
            let mut verified_key = keys.iter().find_map(|key| {
                if deletion_authority::actor_write_signature_valid(&write, key) {
                    <[u8; 32]>::try_from(key.as_slice()).ok()
                } else {
                    None
                }
            });
            let mut did_document_cache: Option<Vec<u8>> = None;
            if verified_key.is_none() {
                if let Some(proof) = deletion_authority::key_proof_bytes(entry) {
                    if let Some(document) = self
                        .resolve_did_document(session_token, &deleted_did)
                        .await?
                    {
                        let verify_key = |proof: &[u8]| {
                            deletion_authority::device_key_from_key_proof(
                                proof,
                                &deleted_did,
                                &write.actor_device_id,
                                write.signed_at_ms,
                                &document,
                            )
                        };
                        let mut key = verify_key(&proof);
                        if key.is_none() {
                            if let Some(current) = self
                                .reanchor_deletion_record(
                                    &proof,
                                    &deleted_did,
                                    deletion_authority::DEVICE_RECORD_COLLECTION,
                                    &write.actor_device_id,
                                    &document,
                                )
                                .await
                            {
                                key = verify_key(&current);
                            }
                        }
                        if let Some(key) = key {
                            if deletion_authority::actor_write_signature_valid(&write, &key) {
                                verified_key = <[u8; 32]>::try_from(key.as_slice()).ok();
                            }
                            keys.push(key);
                        }
                        did_document_cache = Some(document);
                    }
                }
            }
            let Some(verified_key) = verified_key else {
                let reason = if keys.is_empty() {
                    UnverifiedDeletionReason::DeviceKeyUnavailable
                } else {
                    UnverifiedDeletionReason::BadSignature
                };
                if persist {
                    self.store_unverified_account_deletion(
                        cid,
                        entry,
                        &deleted_did,
                        seq,
                        reason,
                        Some(&write),
                    )?;
                }
                return Ok(Some(reason));
            };
            let db = self.require_db_mls()?;
            let revoked_at = db
                .backend()
                .get_account_meta(&deletion_authority::verified_device_revocation_key(
                    &deleted_did,
                    &write.actor_device_id,
                ))?
                .and_then(|raw| raw.parse::<i64>().ok());
            let self_op = db.backend().get_account_meta(
                &deletion_authority::verified_device_revocation_self_op_key(
                    &deleted_did,
                    &write.actor_device_id,
                ),
            )?;
            if self_op.as_deref() != Some(write.operation_id.as_str())
                && deletion_authority::revoked_at_signed_instant(revoked_at, write.signed_at_ms)
            {
                Some(UnverifiedDeletionReason::DeviceRevokedAtSignedAt)
            } else {
                let applied_op = db
                    .backend()
                    .get_labyrinth_state(&deletion_authority::deletion_operation_key(
                        cid,
                        &deleted_did,
                        &write.operation_id,
                    ))?
                    .as_deref()
                    .and_then(|raw| std::str::from_utf8(raw).ok()?.parse::<i64>().ok());
                if applied_op.is_some_and(|prior_seq| prior_seq != seq) {
                    Some(UnverifiedDeletionReason::Replayed)
                } else {
                    let marker = db
                        .backend()
                        .get_labyrinth_state(&chat_wire::account_deletion_key(cid, &deleted_did))?
                        .as_deref()
                        .and_then(AppliedAccountDeletion::decode);
                    if marker
                        .as_ref()
                        .and_then(|m| m.operation(&write.operation_id))
                        .is_some_and(|op| {
                            op.seq == seq
                                && op.signed_at_ms == write.signed_at_ms
                                && op.actor_device_id.as_deref()
                                    == Some(write.actor_device_id.as_str())
                        })
                    {
                        return Ok(None);
                    }
                    match deletion_authority::revocation_proof_bytes(entry) {
                        Ok(None) => Some(UnverifiedDeletionReason::RevocationStatusUnproven),
                        Err(reason) => Some(reason),
                        Ok(Some(rev_proof)) => {
                            let doc_opt = match did_document_cache {
                                Some(doc) => Some(doc),
                                None => {
                                    self.resolve_did_document(session_token, &deleted_did)
                                        .await?
                                }
                            };
                            match doc_opt {
                                None => Some(UnverifiedDeletionReason::RevocationStatusUnproven),
                                Some(doc) => {
                                    let verify = |proof: &[u8]| {
                                        deletion_authority::verify_self_deletion_revocation_proof(
                                            proof,
                                            &deleted_did,
                                            &write,
                                            &verified_key,
                                            &doc,
                                        )
                                    };
                                    let mut result = verify(&rev_proof);
                                    if result.is_err() {
                                        if let Some(current) = self
                                            .reanchor_deletion_record(
                                                &rev_proof,
                                                &deleted_did,
                                                deletion_authority::DEVICE_REVOCATION_COLLECTION,
                                                &write.actor_device_id,
                                                &doc,
                                            )
                                            .await
                                        {
                                            result = verify(&current);
                                        }
                                    }
                                    match result {
                                        Ok(()) => {
                                            if !persist {
                                                return Ok(None);
                                            }
                                            let applied = AppliedAccountDeletion {
                                                seq,
                                                signed_at_ms: write.signed_at_ms,
                                                operation_id: write.operation_id.clone(),
                                                actor_device_id: Some(
                                                    write.actor_device_id.clone(),
                                                ),
                                            };
                                            let applied_ok = self.apply_verified_account_deletion(
                                                cid,
                                                &deleted_did,
                                                &applied,
                                                now_ms(),
                                            )?;
                                            if applied_ok {
                                                return Ok(None);
                                            }
                                            Some(UnverifiedDeletionReason::Replayed)
                                        }
                                        Err(reason) => Some(reason),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };
        if let Some(reason) = reason_opt {
            if persist {
                self.store_unverified_account_deletion(
                    cid,
                    entry,
                    &deleted_did,
                    seq,
                    reason,
                    Some(&write),
                )?;
            }
            return Ok(Some(reason));
        }
        Ok(None)
    }

    /// Effects of a verified account deletion: re-checks idempotency inside the write tx,
    /// records the terminal marker + operation ID, removes any prior unverified evidence,
    /// and purges covered local messages and queued witness items.
    fn apply_verified_account_deletion(
        &self,
        cid: &str,
        deleted_did: &str,
        applied: &AppliedAccountDeletion,
        ts: i64,
    ) -> Result<bool, MLSError> {
        let marker_key = chat_wire::account_deletion_key(cid, deleted_did);
        let op_key =
            deletion_authority::deletion_operation_key(cid, deleted_did, &applied.operation_id);
        let unverified_key =
            deletion_authority::unverified_deletion_key(cid, deleted_did, applied.seq);
        self.require_db_mls()?.write_tx(|tx| {
            use deletion_authority::StoredAccountDeletion;
            let existing = tx
                .get_labyrinth_state(&marker_key)?
                .as_deref()
                .map(|raw| {
                    AppliedAccountDeletion::decode(raw).ok_or_else(|| {
                        MLSError::Cryptography("corrupt account deletion marker".into())
                    })
                })
                .transpose()?;
            let expected_seq = applied.seq.to_string();
            if tx
                .get_labyrinth_state(&op_key)?
                .is_some_and(|raw| raw != expected_seq.as_bytes())
            {
                return Ok(false);
            }
            let merged = StoredAccountDeletion::merge_verified(existing.as_ref(), applied.clone())
                .map_err(MLSError::Cryptography)?;
            let encoded = merged.encode().map_err(MLSError::Internal)?;
            tx.put_labyrinth_state(&marker_key, &encoded, ts)?;
            tx.put_labyrinth_state(&op_key, applied.seq.to_string().as_bytes(), ts)?;
            let del_meta_key = deletion_authority::verified_deleted_account_key(deleted_did);
            let del_ms = applied.signed_at_ms.max(0);
            let earliest_del_ms = tx
                .get_account_meta(&del_meta_key)?
                .and_then(|raw| raw.parse::<i64>().ok())
                .map_or(del_ms, |old| old.min(del_ms));
            tx.put_account_meta(&del_meta_key, &earliest_del_ms.to_string(), ts)?;
            tx.delete_labyrinth_state_key(&unverified_key)?;
            tx.purge_covered_account_data(cid, deleted_did, &merged)?;
            Ok(true)
        })
    }

    /// A stored message re-presented by a sequenced entry. Its `I13` receipt must verify against
    /// the retained frame, nonce and original-sender attestation exactly as at first delivery,
    /// and the display row must still be the plaintext that evidence authenticated, before the
    /// cursor moves.
    fn finish_received_archive_evidence(
        &self,
        cid: &str,
        message_id: &str,
        entry_seq: i64,
        entry_id: &str,
        receipt: &Value,
        receipt_key: &[u8],
    ) -> Result<(), MLSError> {
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            let mut convo = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let message = tx.get_message(message_id)?.ok_or_else(|| {
                MLSError::Cryptography(
                    "cached message disappeared before receipt validation".into(),
                )
            })?;
            let raw = tx
                .get_labyrinth_state(&format!("native.message:{cid}:{message_id}"))?
                .ok_or_else(|| {
                    MLSError::Cryptography(
                        "cached message has no retained authenticated archive frame".into(),
                    )
                })?;
            // Live ingestion and history reindex both retain these authenticated fields.
            let evidence: crate::wasm_archive::WasmArchiveEvidence = serde_json::from_slice(&raw)
                .map_err(|e| MLSError::Cryptography(format!("cached archive evidence: {e}")))?;
            let prior_receipt = evidence.sequencer_receipt_json.as_deref().ok_or_else(|| {
                MLSError::Cryptography("cached message has no verified I13 receipt".into())
            })?;
            let prior: chat_wire::StoredArchivedReceipt = serde_json::from_str(prior_receipt)
                .map_err(|e| MLSError::Cryptography(format!("cached archive receipt: {e}")))?;
            serde_json::from_str::<MLSMessagePayload>(&evidence.labyrinth_frame_json)
                .map_err(|e| MLSError::Cryptography(format!("cached archive payload: {e}")))?;
            let nonce: [u8; 32] = evidence
                .frame_nonce_b64
                .as_deref()
                .and_then(|nonce| STANDARD.decode(nonce).ok())
                .and_then(|nonce| nonce.try_into().ok())
                .ok_or_else(|| {
                    MLSError::Cryptography("cached archive nonce must be 32 bytes".into())
                })?;
            let commitment = labyrinth_protocol::receipt::compute_archive_commitment(
                &nonce,
                evidence.labyrinth_frame_json.as_bytes(),
            );
            let attestation: OriginalSenderArchiveAttestationEnvelope = serde_json::from_str(
                evidence
                    .original_sender_attestation_json
                    .as_deref()
                    .ok_or_else(|| {
                        MLSError::Cryptography(
                            "cached message missing original sender attestation".into(),
                        )
                    })?,
            )
            .map_err(|e| {
                MLSError::Cryptography(format!("cached original sender attestation: {e}"))
            })?;
            let (seq, generation, stored_receipt) =
                chat_wire::parse_and_verify_i13_sequencer_receipt(
                    receipt,
                    receipt_key,
                    &convo.sequencer_did,
                    cid,
                    &message.group_id,
                    prior.epoch,
                    entry_id,
                    message_id,
                    &commitment,
                    Some(&attestation),
                )?;
            if evidence.message_id != message_id
                || evidence.conversation_id != cid
                // An imported or replaced row never inherits another frame's receipt.
                || !evidence.plaintext_json.as_ref().map_or_else(
                    || chat_wire::archive_frame_matches_local_plaintext(&message.plaintext_json, &evidence.labyrinth_frame_json),
                    |verified_display| *verified_display == message.plaintext_json,
                )
                || message.epoch != i64::try_from(prior.epoch).unwrap_or(-1)
                || message.seq != entry_seq
                || message.conversation_id != cid
                || message.group_id != convo.group_id
                || attestation.sender_did != message.sender_did
                || attestation.sender_device_id != message.sender_device_id
                || generation != convo.generation.max(0) as u64
                || i64::try_from(seq).ok() != Some(entry_seq)
                || stored_receipt != prior_receipt
            {
                return Err(MLSError::Cryptography(
                    "I13: cached archive proof binding mismatch".into(),
                ));
            }
            wasm_archive_policy::observe_verified_frame(
                tx,
                cid,
                entry_seq,
                &message.sender_did,
                &evidence.labyrinth_frame_json,
                evidence.created_at_ms,
            )?;
            if let Some(marker) = tx.applied_deletion_marker(cid, &message.sender_did)? {
                if marker.covers(entry_seq, Some(prior.issued_at_ms)) {
                    tx.purge_covered_account_data(cid, &message.sender_did, &marker)?;
                }
            }
            convo.last_seq = convo.last_seq.max(entry_seq);
            convo.updated_at_ms = ts;
            tx.upsert_conversation(&convo)
        })
    }

    /// Record a sequenced application entry this device can never decrypt: evidence and a system
    /// gap row at its seq, so the timeline shows the gap and sync moves on to later Commits.
    /// First, in the same transaction, the entry authenticates without its plaintext: its signed
    /// sender is an active, PDS-authorized leaf of the group (`I4`); the signed AAD carries that
    /// leaf's archive commitment and original-sender attestation; and the `I13` receipt of the
    /// method its `kid` names sequenced exactly this entry at `seq`. A stored message keeps its
    /// row. No archive or witness copy exists (no plaintext).
    fn record_undecryptable_entry(
        &self,
        evidence: &chat_wire::UndecryptableEntryEvidence,
        signed_aad: &Value,
        receipt: &Value,
        receipt_key: &[u8],
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
    ) -> Result<(), MLSError> {
        let cid = evidence.conversation_id.as_str();
        let aad = canonical_application_aad_bytes(signed_aad).map_err(|error| {
            MLSError::Cryptography(format!("invalid signed application AAD: {error}"))
        })?;
        let (commitment, attestation) =
            verify_application_aad_archive_evidence(&aad, cid, &evidence.message_id)?;
        if attestation.sender_did != evidence.sender_did
            || attestation.sender_device_id != evidence.sender_device_id
        {
            return Err(MLSError::Cryptography(
                "undecryptable entry attestation differs from its signed sender".into(),
            ));
        }
        let epoch = u64::try_from(evidence.epoch)
            .map_err(|_| MLSError::Cryptography("undecryptable entry epoch is negative".into()))?;
        self.require_db_mls()?.write_tx(|tx| {
            let mut convo = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let member = group
                .members()
                .find(|member| {
                    chat_wire::parse_scoped_credential_did_device(
                        member.credential.serialized_content(),
                    )
                    .is_ok_and(|(did, device)| {
                        did == evidence.sender_did && device == evidence.sender_device_id
                    })
                })
                .ok_or_else(|| {
                    MLSError::Cryptography(
                        "I4: undecryptable entry sender is not an active group leaf".into(),
                    )
                })?;
            chat_wire::verify_leaf_pds_map_i4(
                member.credential.serialized_content(),
                member.signature_key.as_slice(),
                peer_map,
            )?;
            if attestation.sender_transport_public_key.as_slice() != member.signature_key.as_slice()
            {
                return Err(MLSError::Cryptography(
                    "original sender attestation differs from the sender's MLS leaf".into(),
                ));
            }
            let (seq, generation, _) = chat_wire::parse_and_verify_i13_sequencer_receipt(
                receipt,
                receipt_key,
                &convo.sequencer_did,
                cid,
                &convo.group_id,
                epoch,
                &evidence.entry_id,
                &evidence.message_id,
                &commitment,
                Some(&attestation),
            )?;
            if i64::try_from(seq).ok() != Some(evidence.seq) {
                return Err(MLSError::Cryptography(format!(
                    "I13: receipt seq {seq} != entry seq {}",
                    evidence.seq
                )));
            }
            if generation != convo.generation.max(0) as u64 {
                return Err(MLSError::Cryptography(
                    "I13: receipt generation mismatch".into(),
                ));
            }
            if evidence.sender_did != self.account_did
                || evidence.sender_device_id != self.device_id
            {
                record_wasm_peer_send_counter(
                    tx,
                    cid,
                    convo.generation,
                    evidence.epoch,
                    evidence.seq,
                    &evidence.sender_did,
                    &evidence.sender_device_id,
                    evidence.send_counter,
                    evidence.recorded_at_ms,
                )?;
            }
            if tx.get_message(&evidence.message_id)?.is_none() {
                let is_own = evidence.sender_did == self.account_did;
                tx.insert_message(&evidence.gap_row(&convo.group_id, is_own)?)?;
                tx.put_labyrinth_state(
                    &chat_wire::undecryptable_evidence_key(cid, &evidence.message_id),
                    &serde_json::to_vec(evidence)?,
                    evidence.recorded_at_ms,
                )?;
                if !is_own {
                    convo.unread_count = convo.unread_count.saturating_add(1);
                }
            }
            convo.last_seq = convo.last_seq.max(evidence.seq);
            convo.updated_at_ms = evidence.recorded_at_ms;
            tx.upsert_conversation(&convo)
        })
    }

    fn record_undecryptable_application_gap(
        &self,
        cid: &str,
        entry: &ApplicationEntryInput<'_>,
        reason: &'static str,
        epoch: i64,
        error: &MLSError,
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
    ) -> Result<(), MLSError> {
        tracing::warn!(
            conversation_id = cid,
            seq = entry.entry_seq,
            reason,
            %error,
            "recording permanently undecryptable application entry"
        );
        self.record_undecryptable_entry(
            &chat_wire::UndecryptableEntryEvidence {
                version: 1,
                conversation_id: cid.to_owned(),
                message_id: entry.msg_id.to_owned(),
                entry_id: entry.expected_rcpt_entry_id.to_owned(),
                seq: entry.entry_seq,
                epoch,
                sender_did: entry.verified_body["actorDid"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                sender_device_id: entry.verified_body["actorDeviceId"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                send_counter: entry
                    .peer_counter
                    .map(|(_, _, _, _, send_counter)| *send_counter),
                reason: reason.to_owned(),
                recorded_at_ms: entry.ts,
            },
            &entry.verified_body["aad"],
            entry.rcpt_val,
            entry.rcpt_key,
            peer_map,
        )
    }

    /// The PDS-authorized key of exactly `(did, device)`, reading `did`'s device records once.
    pub(crate) async fn pds_device_key(
        &self,
        session_token: &str,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
        did: &str,
        device: &str,
    ) -> Result<Vec<u8>, MLSError> {
        if !peer_map.contains_key(did) {
            let pairs = self
                .verify_peer_device_keys_via_pds(session_token, did)
                .await?;
            peer_map.insert(did.to_owned(), pairs);
        }
        chat_wire::authorized_device_key(did, device, peer_map)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                MLSError::Cryptography(format!("I4: {did}#{device} is not a PDS-authorized device"))
            })
    }

    /// The invitation chain: `invitee` holds a pending invitation to `pass.cid` that verifies.
    /// The `creationEntry` or `policyEntry` inviting it (the one whose signed `transitionId` an
    /// acceptance's `provenance` names, else any naming `invitee` as pending) is sought among
    /// this pass's entries before `before_seq`, then by paging `getEntries` from seq 0. Found,
    /// it must verify under the PDS-authorized key of exactly its signing device, carry a valid
    /// I13 receipt bound to its sequence, and name `invitee`'s pending row, with exactly
    /// `provenance` when given: anything else is an error.
    /// Not found is an error when this device reads seq 1. Otherwise the invitation predates
    /// this device's readable history (mls-ds never makes a later joiner a recipient of earlier
    /// control entries), and the actor's device signature and coordinate step stand alone.
    ///
    /// Returns the seq of the invitation it verified; `None` when the invitation predates this
    /// device's readable history.
    async fn verify_invitation_chain(
        &self,
        pass: &SyncPass<'_>,
        sequencer_did: &str,
        invitee: &str,
        provenance: Option<&Value>,
        before_seq: i64,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
    ) -> Result<Option<i64>, MLSError> {
        let refused = |what: &str| MLSError::Cryptography(format!("invitation chain: {what}"));
        // An unverified selection: the invitation found must then verify.
        let invitation = |entries: &[Value]| {
            entries.iter().find_map(|entry| {
                if !entry["seq"].as_i64().is_some_and(|seq| seq < before_seq) {
                    return None;
                }
                let kind = chat_wire::signed_entry_kind(entry).ok().filter(|kind| {
                    matches!(
                        kind,
                        SignedMutationKind::Creation | SignedMutationKind::PolicyTransition
                    )
                })?;
                let body = &entry["signedRequest"]["body"];
                let names = match provenance {
                    Some(provenance) => {
                        body["transitionId"] == provenance["invitationTransitionId"]
                    }
                    None => {
                        chat_wire::invitation_provenance(kind, body, pass.cid, invitee).is_some()
                    }
                };
                names.then(|| (kind, entry.clone()))
            })
        };
        let mut found = invitation(pass.batch);
        let mut reads_seq_1 = false;
        let mut after_seq = 0i64;
        for _page in 0..50 {
            if found.is_some() {
                break;
            }
            let after = after_seq.to_string();
            let page = self
                .ds_signed_get(
                    pass.session_token,
                    pass.canonical_dev_id,
                    "blue.catbird.chat.getEntries",
                    &[
                        ("actorDeviceId", pass.canonical_dev_id),
                        ("afterSeq", &after),
                        ("conversationId", pass.cid),
                        ("limit", "100"),
                    ],
                    pass.signer,
                )
                .await?;
            let entries = page["entries"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            reads_seq_1 |= entries.iter().any(|entry| entry["seq"] == 1);
            found = invitation(entries);
            let last = entries
                .iter()
                .filter_map(|entry| entry["seq"].as_i64())
                .max()
                .unwrap_or(after_seq);
            if !page["hasMore"].as_bool().unwrap_or(entries.len() >= 100)
                || last <= after_seq
                || last + 1 >= before_seq
            {
                break;
            }
            after_seq = last;
        }
        let Some((kind, invitation)) = found else {
            return if reads_seq_1 {
                Err(refused("no invitation in history that starts at seq 1"))
            } else {
                Ok(None)
            };
        };
        let body = &invitation["signedRequest"]["body"];
        let (did, device) = match provenance {
            Some(provenance) => (
                &provenance["invitedByDid"],
                &provenance["invitedByDeviceId"],
            ),
            None => (&body["actorDid"], &body["actorDeviceId"]),
        };
        let (Some(did), Some(device)) = (did.as_str(), device.as_str()) else {
            return Err(refused("no signing device"));
        };
        let key = self
            .pds_device_key(pass.session_token, peer_map, did, device)
            .await?;
        let (verified, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &invitation["signedRequest"],
            kind,
            &key,
        )?;
        let invitation_seq = invitation["seq"]
            .as_i64()
            .ok_or_else(|| refused("the verified invitation has no seq"))?;
        self.verify_control_entry_receipt(
            pass.session_token,
            sequencer_did,
            pass.cid,
            &invitation,
            &verified,
            &request_digest,
        )
        .await?;
        match chat_wire::invitation_provenance(kind, &verified, pass.cid, invitee) {
            Some(named) if provenance.is_none_or(|provenance| *provenance == named) => {
                Ok(Some(invitation_seq))
            }
            _ => Err(refused(
                "the invitation does not invite the actor as signed",
            )),
        }
    }

    /// A sequenced control entry of `kind` that carries no Commit, verified under its kind's
    /// authority and bound to `pass.cid` before any effect. Returns its verified body, the
    /// coordinate it moves the conversation to, if any, and the seq of the invitation the
    /// invitation chain verified for its actor, if the chain ran and found one:
    /// - `policyEntry`, `metadataEntry`: a current leaf; `next` is `prior` one `stateVersion` on.
    /// - `participantAcceptanceEntry`: the actor's device, with the invitation chain its signed
    ///   `invitationProvenance` names; `next` likewise. It never accepts a direct request.
    /// - `conversationCloseEntry`: a current leaf, or in a direct conversation any participant
    ///   device (a pending invitee may close it); `retired` is `prior` one `stateVersion` on,
    ///   superseded.
    /// - `zeroLeafLeaveEntry`: a participant device; `next` likewise.
    /// - `leaveRequestEntry`: a current leaf; `resetRequestEntry`, `resetActivationEntry`,
    ///   `leaveCancellationEntry`, `creationEntry`: a participant device. These only bind the
    ///   conversation; a reset activation then applies only as
    ///   [`Self::apply_reset_activation`] allows, the others change nothing beyond the cursor.
    ///
    /// A current leaf is [`Self::control_signer_key`]'s. A participant device is the
    /// PDS-authorized device of a DID holding a current leaf, or of an invitee the invitation
    /// chain verifies ([`Self::verify_invitation_chain`]).
    async fn verify_control_entry(
        &self,
        pass: &SyncPass<'_>,
        kind: SignedMutationKind,
        entry: &Value,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
    ) -> Result<(Value, Option<Value>, Option<i64>), MLSError> {
        use SignedMutationKind as K;
        let cid = pass.cid;
        let sequencer_did = self
            .require_db_mls()?
            .backend()
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::group_not_found(cid))?
            .sequencer_did;
        let signed = &entry["signedRequest"];
        let seq = entry["seq"].as_i64().unwrap_or_default();
        let actor = signed
            .pointer("/body/actorDid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let device = signed
            .pointer("/body/actorDeviceId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let leaf_key = self.control_signer_key(
            cid,
            Some(actor),
            Some(device),
            peer_map,
            pass.canonical_dev_id,
            pass.signer,
        );
        let mut invitation_seq = None;
        let (body, request_digest) = match kind {
            K::PolicyTransition
            | K::MetadataTransition
            | K::SetWorkspaceBinding
            | K::LeaveRequest => {
                chat_wire::verify_signed_mutation_body_and_digest(signed, kind, &leaf_key?)?
            }
            K::ConversationClose if leaf_key.is_ok() => {
                chat_wire::verify_signed_mutation_body_and_digest(signed, kind, &leaf_key?)?
            }
            K::ParticipantAcceptance => {
                let key = self
                    .pds_device_key(pass.session_token, peer_map, actor, device)
                    .await?;
                let verified =
                    chat_wire::verify_signed_mutation_body_and_digest(signed, kind, &key)?;
                invitation_seq = self
                    .verify_invitation_chain(
                        pass,
                        &sequencer_did,
                        actor,
                        Some(&verified.0["invitationProvenance"]),
                        seq,
                        peer_map,
                    )
                    .await?;
                verified
            }
            K::ConversationClose
            | K::ZeroLeafLeave
            | K::ResetRequest
            | K::ResetActivation
            | K::LeaveCancellation
            | K::Creation => {
                let key = self
                    .pds_device_key(pass.session_token, peer_map, actor, device)
                    .await?;
                let verified =
                    chat_wire::verify_signed_mutation_body_and_digest(signed, kind, &key)?;
                if kind == K::ConversationClose && verified.0["conversationKind"] != "direct" {
                    return Err(MLSError::Cryptography(
                        "I4: only a current leaf closes a group conversation".into(),
                    ));
                }
                if !self.is_member_did(cid, actor)? {
                    invitation_seq = self
                        .verify_invitation_chain(pass, &sequencer_did, actor, None, seq, peer_map)
                        .await?;
                }
                verified
            }
            _ => {
                return Err(MLSError::Cryptography(
                    "entry is not a control entry".into(),
                ))
            }
        };
        // A migration receipt is issued by the signed successor, not the old
        // delivery service. Authorize the actor before resolving that DID.
        let migration = if kind == K::ResetActivation {
            catbird_mls::client::extract_reset_activation_migration(&body)?
        } else {
            None
        };
        let receipt_did = if let Some(mig) = &migration {
            chat_wire::require_active_admin(
                stored_roster(self.require_db_mls()?.backend(), cid)?.as_ref(),
                actor,
                cid,
            )?;
            &mig.new_sequencer_did
        } else {
            &sequencer_did
        };
        self.verify_control_entry_receipt(
            pass.session_token,
            receipt_did,
            cid,
            entry,
            &body,
            &request_digest,
        )
        .await?;
        let next = match kind {
            K::ConversationClose => Some(chat_wire::verify_coordinate_step(
                &body["prior"],
                &body["retired"],
                cid,
                "superseded",
            )?),
            K::PolicyTransition
            | K::MetadataTransition
            | K::SetWorkspaceBinding
            | K::ParticipantAcceptance
            | K::ZeroLeafLeave => Some(chat_wire::verify_state_version_step(&body, cid)?),
            _ if binds_only(&body, cid) => None,
            _ => {
                return Err(MLSError::Cryptography(
                    "control entry is signed for a different conversation".into(),
                ))
            }
        };
        Ok((body, next, invitation_seq))
    }

    /// A sequenced Commit-bearing entry (`commitEntry`, `leafRecoveryFulfillmentEntry`,
    /// `leaveCommitFulfillmentEntry`) of `kind`, applied only once verified, in one transaction
    /// with its verified `next` and the cursor; that moves the coordinate past any leaf-recovery
    /// authorization, which goes, and ends the pending invitations of the participants it
    /// removes. Where this sync merges it, its manifest's participant effects reach the verified
    /// roster ([`apply_verified_roster_effects`]). Returns whether it removed this device. A
    /// missing local group is an error.
    ///
    /// This device's own echo verifies under its own signer. Its Commit is merged already, or
    /// its `commit_transition` journal (the same transition, Commit digest and `next`, staged
    /// from exactly the local prior MLS state) merges it now; an own Commit neither merged nor
    /// journaled is an error, so `next` is never written over an unmerged epoch. An older echo
    /// closing a sequence gap behind a later durable Commit only moves the cursor.
    ///
    /// A peer's verifies under its actor's current leaf key, and only the verified body's
    /// Commit is processed: at the local epoch, sent by exactly that leaf. Merged, its signed
    /// `next` must name the local MLS state at the local generation, one `stateVersion` past
    /// its `prior`. Its metadata snapshot comes from the verified body alone.
    #[allow(clippy::too_many_arguments)]
    async fn apply_synced_commit(
        &self,
        session_token: &str,
        cid: &str,
        entry: &Value,
        kind: SignedMutationKind,
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<bool, MLSError> {
        let refused = |what: &str| MLSError::Cryptography(format!("Commit entry: {what}"));
        let signed = &entry["signedRequest"];
        let entry_seq = entry["seq"].as_i64().ok_or_else(|| refused("no seq"))?;
        let actor_did = signed.pointer("/body/actorDid").and_then(Value::as_str);
        let actor_dev = signed
            .pointer("/body/actorDeviceId")
            .and_then(Value::as_str);
        let own =
            actor_did == Some(self.account_did.as_str()) && actor_dev == Some(canonical_dev_id);
        // Actor labels only route: the complete body verifies before any effect.
        let (body, request_digest) = if own {
            chat_wire::verify_own_commit_body_and_digest(signed, signer.public())?
        } else {
            let key = self.control_signer_key(
                cid,
                actor_did,
                actor_dev,
                peer_map,
                canonical_dev_id,
                signer,
            )?;
            chat_wire::verify_signed_mutation_body_and_digest(signed, kind, &key)?
        };
        let sequencer_did = self
            .require_db_mls()?
            .backend()
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::group_not_found(cid))?
            .sequencer_did;
        self.verify_control_entry_receipt(
            session_token,
            &sequencer_did,
            cid,
            entry,
            &body,
            &request_digest,
        )
        .await?;
        if body["prior"]["conversationId"].as_str() != Some(cid)
            || body["next"]["conversationId"].as_str() != Some(cid)
        {
            return Err(refused("signed for a different conversation"));
        }
        let next = chat_wire::canonicalize_wire_coordinate(&body["next"], None)?;
        let canonical_prior = chat_wire::canonicalize_wire_coordinate(&body["prior"], Some(cid))?;
        let commit = chat_wire::json_bytes(&body["commit"]["bytes"])?;
        let own_leaf = format!("{}#{canonical_dev_id}", self.account_did).into_bytes();
        let policy_kind = match kind {
            SignedMutationKind::CommitTransition => {
                crate::security_policy::CommitKindPolicy::CommitTransition
            }
            SignedMutationKind::LeaveCommitFulfillment => {
                crate::security_policy::CommitKindPolicy::LeaveCommitFulfillment
            }
            SignedMutationKind::LeafRecoveryFulfillment => {
                crate::security_policy::CommitKindPolicy::LeafRecoveryFulfillment
            }
            SignedMutationKind::BatchMembershipFulfillment => {
                crate::security_policy::CommitKindPolicy::BatchMembershipFulfillment
            }
            _ => return Err(refused("unexpected Commit kind")),
        };
        let verified_prior_leave = if !own && kind == SignedMutationKind::LeaveCommitFulfillment {
            let leave_req_id = body["leaveRequestId"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| refused("LeaveCommitFulfillment missing leaveRequestId"))?;
            self.resolve_verified_prior_leave_request(
                session_token,
                &sequencer_did,
                cid,
                leave_req_id,
                entry_seq,
                canonical_dev_id,
                signer,
            )
            .await?
        } else {
            None
        };
        // Evict cached PDS device keys for Commit actors and affected participants (`acf_314eb14b`).
        {
            let mut cache = self.pds_device_key_cache.borrow_mut();
            if let Some(adid) = body["actorDid"].as_str() {
                cache.remove(adid);
            }
            if let Some(changes) = body["manifest"]["participantChanges"].as_array() {
                for ch in changes {
                    if let Some(d) = ch["userDid"].as_str() {
                        cache.remove(d);
                    }
                }
            }
            if let Some(leaves) = body["manifest"]["leafChanges"].as_array() {
                for ch in leaves {
                    if let Some(d) = ch["userDid"].as_str() {
                        cache.remove(d);
                    }
                }
            }
        }
        let ts = now_ms();
        let mut leaf_events: Vec<catbird_mls::client::traits::PlatformChangeEvent> = Vec::new();
        let kicked = self.require_db_mls()?.write_tx(|tx| {
            let mut c = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let group_id = GroupId::from_slice(&c.group_id);
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let load = || {
                MlsGroup::load(provider.storage(), &group_id)
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    .ok_or_else(|| refused("no local MLS group"))
            };
            let mut group = load()?;
            let mut kicked = false;
            // This sync merges the Commit: a peer's, or an own one from its journal.
            let mut merged = false;
            if own {
                let (Some(generation), Some(epoch)) =
                    (next["generation"].as_i64(), next["epoch"].as_u64())
                else {
                    return Err(refused("own next coordinate"));
                };
                let local_epoch = group.epoch().as_u64();
                if generation < c.generation || (generation == c.generation && epoch < local_epoch)
                {
                    // An older echo closing a sequence gap behind a later durable Commit.
                    c.last_seq = c.last_seq.max(entry_seq);
                    c.updated_at_ms = ts;
                    tx.upsert_conversation(&c)?;
                    return Ok(false);
                }
                if generation != c.generation {
                    return Err(refused("own Commit is not for the local generation"));
                }
                let transition_id = body["transitionId"].as_str().unwrap_or_default();
                let journal = get_commit_transition(tx, cid, transition_id)?;
                match journal {
                    Some(pending) => {
                        let digest: [u8; 32] = Sha256::digest(&commit).into();
                        if pending.conversation_id != cid
                            || pending.commit_sha256 != digest
                            || chat_wire::canonicalize_wire_coordinate(&pending.next, None)? != next
                        {
                            return Err(refused("journal does not match the sequenced own Commit"));
                        }
                        if local_epoch < epoch {
                            // The staged state applies only over the prior it was staged from.
                            let prior =
                                chat_wire::canonicalize_wire_coordinate(&pending.prior, None)?;
                            if prior["generation"].as_i64() != Some(c.generation)
                                || chat_wire::require_coordinate_names_group(
                                    &prior, &group, &provider,
                                )
                                .is_err()
                            {
                                return Err(refused(
                                    "journal is not staged from the local prior MLS state",
                                ));
                            }
                            pending.kv_batch.apply(tx)?;
                            group = load()?;
                            merged = true;
                            if kind == SignedMutationKind::CommitTransition {
                                if let Some(target_did) = &pending.removed_participant_did {
                                    crate::wasm_client_mutations::put_participant_removal(
                                        tx, cid, target_did,
                                    )?;
                                }
                            }
                        }
                    }
                    None if local_epoch < epoch => {
                        return Err(MLSError::InvalidState(format!(
                            "unapplied own Commit {transition_id} has no recovery journal"
                        )));
                    }
                    None => {}
                }
                chat_wire::require_coordinate_names_group(&next, &group, &provider)?;
                tx.put_account_meta(
                    &format!("metadata_snapshot_json:{cid}"),
                    &body["metadataSnapshot"].to_string(),
                    ts,
                )?;
            } else {
                // Every Commit snapshot is an epoch carry, never an authored metadata edit.
                // Decrypt the authenticated prior while its exporter secret is still current;
                // a non-removed recipient verifies the next snapshot against it after the merge.
                let prior_metadata =
                    wasm_archive_policy::metadata_snapshot_plaintext_for_carry_forward(
                        tx, cid, &mut group, &provider,
                    );
                let message = MlsMessageIn::tls_deserialize_exact(&commit)
                    .map_err(|e| refused(&format!("deserialize: {e:?}")))?
                    .try_into_protocol_message()
                    .map_err(|e| refused(&format!("protocol message: {e:?}")))?;
                if message.epoch() != group.epoch() {
                    return Err(refused("not for the local epoch"));
                }
                // An added KeyPackage's lifetime is checked at the time the sequencer accepted
                // this Commit (its I13 receipt, verified above), not on this device's clock.
                // RFC 9420 Section 7.3 leaves the receiver's check optional because "the
                // LeafNode might have expired in the time between when the message was sent and
                // when it was received"; mls-ds keeps the entry, so a device syncing after the
                // expiry would otherwise fail here on every sync.
                let sequenced_at_ms = entry["sequencerReceipt"]["issuedAtMs"]
                    .as_i64()
                    .ok_or_else(|| refused("receipt has no issuance time"))?;
                let processed = group
                    .process_message_with_lifetime_policy(
                        &provider,
                        message,
                        LeafNodeLifetimePolicy::VerifyAt(sequenced_at_ms.max(0) as u64 / 1000),
                    )
                    .map_err(|e| refused(&format!("process: {e:?}")))?;
                let actor = format!(
                    "{}#{}",
                    body["actorDid"].as_str().unwrap_or_default(),
                    body["actorDeviceId"].as_str().unwrap_or_default()
                );
                if processed.credential().serialized_content() != actor.as_bytes() {
                    return Err(refused("its MLS sender is not the signed actor"));
                }
                let sender = processed.sender().clone();
                let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content()
                else {
                    return Err(refused("carries no MLS Commit"));
                };
                chat_wire::verify_staged_commit_pds_map_i4(&group, &sender, &staged, peer_map)?;
                let (proposals, prior_leaves) =
                    crate::security_policy::extract_staged_commit_proposals(
                        &group,
                        &sender,
                        &staged,
                        provider.crypto(),
                    )
                    .map_err(map_commit_auth_err)?;
                let roster = stored_roster(tx, cid)?;
                crate::security_policy::verify_commit_manifest_and_authorization(
                    cid,
                    policy_kind,
                    entry_seq,
                    &body,
                    &proposals,
                    &prior_leaves,
                    roster.as_ref(),
                    verified_prior_leave.as_ref(),
                    Some(&canonical_prior),
                )
                .map_err(map_commit_auth_err)?;
                kicked = staged.self_removed()
                    || staged.remove_proposals().any(|proposal| {
                        let removed = proposal.remove_proposal().removed();
                        group.members().any(|member| {
                            member.index == removed
                                && member.credential.serialized_content() == own_leaf.as_slice()
                        })
                    });
                let mut newly_added_d1_leaves: Vec<(String, String, Vec<u8>)> = Vec::new();
                if !kicked {
                    for add_prop in staged.add_proposals() {
                        let leaf_node = add_prop.add_proposal().key_package().leaf_node();
                        if let Ok((added_did, added_dev)) =
                            crate::security_policy::split_leaf_credential(
                                leaf_node.credential().serialized_content(),
                            )
                        {
                            newly_added_d1_leaves.push((
                                added_did.clone(),
                                added_dev.clone(),
                                leaf_node.signature_key().as_slice().to_vec(),
                            ));
                            if added_did == self.account_did {
                                if added_dev != canonical_dev_id {
                                    let expected_hex =
                                        hex::encode(leaf_node.signature_key().as_slice());
                                    let recognized = tx.get_account_meta(&format!(
                                        "recognized_own_device:{added_dev}"
                                    ))?;
                                    if recognized.as_deref() != Some(expected_hex.as_str()) {
                                        leaf_events.push(
                                            catbird_mls::client::traits::PlatformChangeEvent::UnexpectedOwnLeafAdded {
                                                conversation_id: cid.to_owned(),
                                                device_id: added_dev,
                                            },
                                        );
                                    }
                                }
                            } else {
                                leaf_events.push(
                                    catbird_mls::client::traits::PlatformChangeEvent::PeerDeviceAdded {
                                        conversation_id: cid.to_owned(),
                                        peer_did: added_did,
                                        device_id: added_dev,
                                    },
                                );
                            }
                        }
                    }
                }
                group
                    .merge_staged_commit(&provider, *staged)
                    .map_err(|e| refused(&format!("merge: {e:?}")))?;
                merged = true;
                // A Commit removing this device merges as public state only (OpenMLS): the removed
                // device never derives the new epoch's transcript hash and confirmation tag, so it
                // checks the group and epoch `next` names. Every other device checks the full MLS
                // state.
                if !kicked {
                    chat_wire::require_coordinate_names_group(&next, &group, &provider)?;
                } else if chat_wire::json_bytes(&next["groupId"])? != group.group_id().as_slice()
                    || next["epoch"].as_u64() != Some(group.epoch().as_u64())
                {
                    return Err(refused("next does not name the merged group"));
                }
                if next["generation"].as_i64() != Some(c.generation)
                    || next["stateVersion"].as_i64()
                        != body["prior"]["stateVersion"]
                            .as_i64()
                            .and_then(|version| version.checked_add(1))
                {
                    return Err(refused(
                        "next is not the local generation one stateVersion on",
                    ));
                }
                if !kicked {
                    let prior_metadata = prior_metadata?;
                    let snapshot = &body["metadataSnapshot"];
                    let decrypted =
                        wasm_archive_policy::decrypt_metadata_snapshot_for_current_group(
                            tx, cid, snapshot, &mut group, &provider,
                        )?;
                    if !wasm_archive_policy::is_exact_metadata_epoch_carry(
                        prior_metadata.snapshot(),
                        prior_metadata.plaintext(),
                        snapshot,
                        &decrypted.plaintext,
                    ) {
                        return Err(refused(
                            "metadata snapshot is not an exact carry from the prior epoch",
                        ));
                    }
                    let row = chat_wire::group_metadata_row_from_v1(
                        cid,
                        decrypted
                            .metadata_version
                            .try_into()
                            .map_err(|_| refused("metadata version overflows local storage"))?,
                        decrypted
                            .epoch
                            .try_into()
                            .map_err(|_| refused("metadata epoch overflows local storage"))?,
                        &decrypted.metadata,
                        ts,
                    )?;
                    c.title = row.title.clone();
                    tx.upsert_group_metadata(&row)?;
                    tx.put_account_meta(
                        &format!("metadata_snapshot_json:{cid}"),
                        &snapshot.to_string(),
                        ts,
                    )?;
                }
                let is_channel_commit = tx
                    .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                    .as_deref()
                    == Some("channel");
                if is_channel_commit && !kicked {
                    let d1_key = catbird_mls::client::channel_scaling::channel_d1_state_key(cid);
                    let mut d1_state: catbird_mls::client::channel_scaling::ChannelD1VerificationState = tx
                        .get_account_meta(&d1_key)?
                        .and_then(|raw| serde_json::from_str(&raw).ok())
                        .unwrap_or_default();
                    for (a_did, a_dev, a_key) in &newly_added_d1_leaves {
                        d1_state.upsert_leaf(
                            a_did,
                            a_dev,
                            a_key,
                            catbird_mls::client::channel_scaling::ChannelD1LeafStatus::Verified,
                            ts,
                        );
                    }
                    let live_leaves: Vec<(String, String, Vec<u8>)> = group
                        .members()
                        .filter_map(|m| {
                            chat_wire::parse_scoped_credential_did_device(
                                m.credential.serialized_content(),
                            )
                            .ok()
                            .map(|(d, dev)| (d, dev, m.signature_key))
                        })
                        .collect();
                    d1_state.sync_with_live_leaves(&live_leaves, ts);
                    tx.put_account_meta(&d1_key, &serde_json::to_string(&d1_state)?, ts)?;
                    tx.put_account_meta(
                        &catbird_mls::client::channel_scaling::channel_leaf_count_key(cid),
                        &live_leaves.len().to_string(),
                        ts,
                    )?;
                    if let Ok(ct_count) =
                        catbird_mls::client::channel_scaling::count_commit_update_path_ciphertexts(
                            &commit,
                        )
                    {
                        tx.put_account_meta(
                            &catbird_mls::client::channel_scaling::channel_last_commit_ct_key(cid),
                            &ct_count.to_string(),
                            ts,
                        )?;
                    }
                }
            }
            if let Some(prior) = body["prior"]["epoch"].as_u64() {
                advance_wasm_counter_epoch(tx, cid, c.generation, prior, &group, ts)?;
            }
            if !kicked
                && tx
                    .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                    .is_some_and(|k| k == "channel")
            {
                let factors =
                    catbird_mls::client::channel_archive::extract_commit_era_factors(
                        kind, &body, false,
                    );
                let _ = crate::wasm_channel_archive::apply_channel_commit_era_tx(
                    tx,
                    &group,
                    &provider,
                    cid,
                    c.generation.max(0) as u64,
                    &factors,
                    &self.account_did,
                    ts,
                );
            }
            c.epoch = group.epoch().as_u64() as i64;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next.to_string(), ts)?;
            // The Commit moved the coordinate: it consumed or superseded any leaf-recovery
            // authorization, and ends the invitations of the participants it removes.
            tx.delete_account_meta(&chat_wire::leaf_recovery_authorization_key(cid))?;
            let removed_dids = chat_wire::removed_participants(kind, &body);
            for did in &removed_dids {
                tx.put_account_meta(
                    &chat_wire::invitation_closed_key(cid, did),
                    &entry_seq.to_string(),
                    ts,
                )?;
            }
            if kind == SignedMutationKind::CommitTransition {
                record_invite_link_removals(tx, cid, &removed_dids, entry_seq, ts)?;
                record_removed_dids_in_timeline(tx, cid, entry_seq, &removed_dids, ts)?;
            } else if kind == SignedMutationKind::LeaveCommitFulfillment {
                purge_pending_join_adds_for_dids(tx, cid, &removed_dids, ts)?;
                record_removed_dids_in_timeline(tx, cid, entry_seq, &removed_dids, ts)?;
            } else if kind == SignedMutationKind::LeafRecoveryFulfillment {
                if let Some(rec_id) = body["recoveryRequestId"].as_str() {
                    consume_verified_join_add(tx, cid, rec_id, ts)?;
                }
            } else if kind == SignedMutationKind::BatchMembershipFulfillment {
                for rec_id in body
                    .pointer("/manifest/recoveryRequestIds")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    consume_verified_join_add(tx, cid, rec_id, ts)?;
                }
                let batch_leave_ids: BTreeSet<&str> = body
                    .pointer("/manifest/leaveRequestIds")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                if !removed_dids.is_empty() {
                    if batch_leave_ids.is_empty() {
                        record_invite_link_removals(tx, cid, &removed_dids, entry_seq, ts)?;
                    } else {
                        purge_pending_join_adds_for_dids(tx, cid, &removed_dids, ts)?;
                        for leave_id in &batch_leave_ids {
                            tx.delete_account_meta(
                                &crate::security_policy::verified_leave_request_key(cid, leave_id),
                            )?;
                        }
                    }
                    record_removed_dids_in_timeline(tx, cid, entry_seq, &removed_dids, ts)?;
                }
            }
            if merged {
                apply_verified_roster_effects(tx, cid, kind, &body, ts)?;
                if let Some(updated_roster) = stored_roster(tx, cid)? {
                    let is_channel = tx
                        .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                        .is_some_and(|k| k == "channel");
                    if is_channel
                        || tx
                            .get_account_meta(&catbird_mls::workspaces::channel_role_timeline_key(
                                cid,
                            ))?
                            .is_some()
                    {
                        record_roster_roles_in_timeline(tx, cid, entry_seq, &updated_roster, ts)?;
                    }
                }
            }
            if kind == SignedMutationKind::LeaveCommitFulfillment {
                if let Some(leave_req_id) = body["leaveRequestId"].as_str() {
                    tx.delete_account_meta(&crate::security_policy::verified_leave_request_key(
                        cid,
                        leave_req_id,
                    ))?;
                }
            }
            prune_commit_transitions(tx, cid, c.generation, c.epoch, kicked)?;
            c.last_seq = c.last_seq.max(entry_seq);
            c.updated_at_ms = ts;
            tx.upsert_conversation(&c)?;
            Ok(kicked)
        })?;
        for event in leaf_events {
            self.notify_platform_change(event);
        }
        Ok(kicked)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn resolve_verified_prior_leave_request(
        &self,
        session_token: &str,
        sequencer_did: &str,
        cid: &str,
        leave_request_id: &str,
        before_seq: i64,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<Option<crate::security_policy::VerifiedLeaveRequestRecord>, MLSError> {
        let meta_key = crate::security_policy::verified_leave_request_key(cid, leave_request_id);
        if let Some(raw) = self
            .require_db_mls()?
            .backend()
            .get_account_meta(&meta_key)?
        {
            let record: crate::security_policy::VerifiedLeaveRequestRecord =
                serde_json::from_str(&raw).map_err(MLSError::from)?;
            return Ok(Some(record));
        }

        // Historical fallback (e.g. a device that joined via Welcome after `leaveRequestEntry`
        // was sequenced at `seq < before_seq`): scan ordered `getEntries` strictly before
        // `before_seq`, verify the `leaveRequestEntry` signature + I13 receipt, and confirm no
        // verified `leaveCancellationEntry` cancelled it before `before_seq`.
        let mut temp_peer_map = BTreeMap::new();
        let mut found_req: Option<crate::security_policy::VerifiedLeaveRequestRecord> = None;
        let mut after_seq = 0i64;
        for _page in 0..50 {
            let after = after_seq.to_string();
            let page = self
                .ds_signed_get(
                    session_token,
                    canonical_dev_id,
                    "blue.catbird.chat.getEntries",
                    &[
                        ("actorDeviceId", canonical_dev_id),
                        ("afterSeq", &after),
                        ("conversationId", cid),
                        ("limit", "100"),
                    ],
                    signer,
                )
                .await?;
            let Some(entries) = page
                .get("entries")
                .or_else(|| page.get("items"))
                .and_then(Value::as_array)
            else {
                break;
            };
            if entries.is_empty() {
                break;
            }
            let mut max_page_seq = after_seq;
            for entry in entries {
                let Some(seq) = entry["seq"].as_i64() else {
                    continue;
                };
                max_page_seq = max_page_seq.max(seq);
                if seq >= before_seq {
                    break;
                }
                let Ok(ekind) = chat_wire::signed_entry_kind(entry) else {
                    continue;
                };
                if ekind == SignedMutationKind::LeaveRequest
                    && entry
                        .pointer("/signedRequest/body/leaveRequestId")
                        .and_then(Value::as_str)
                        == Some(leave_request_id)
                {
                    let signed = &entry["signedRequest"];
                    let actor = signed
                        .pointer("/body/actorDid")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let dev = signed
                        .pointer("/body/actorDeviceId")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let key = self
                        .pds_device_key(session_token, &mut temp_peer_map, actor, dev)
                        .await?;
                    let (vbody, rdigest) = chat_wire::verify_signed_mutation_body_and_digest(
                        signed,
                        SignedMutationKind::LeaveRequest,
                        &key,
                    )?;
                    self.verify_control_entry_receipt(
                        session_token,
                        sequencer_did,
                        cid,
                        entry,
                        &vbody,
                        &rdigest,
                    )
                    .await?;
                    let canon_prior =
                        chat_wire::canonicalize_wire_coordinate(&vbody["prior"], Some(cid))?;
                    found_req = Some(crate::security_policy::VerifiedLeaveRequestRecord {
                        conversation_id: cid.to_owned(),
                        leave_request_id: leave_request_id.to_owned(),
                        requester_did: actor.to_owned(),
                        prior: canon_prior,
                        seq,
                        cancelled: false,
                    });
                } else if ekind == SignedMutationKind::LeaveCancellation
                    && entry
                        .pointer("/signedRequest/body/leaveRequestId")
                        .and_then(Value::as_str)
                        == Some(leave_request_id)
                {
                    if let Some(ref mut req) = found_req {
                        if seq > req.seq {
                            let signed = &entry["signedRequest"];
                            let actor = signed
                                .pointer("/body/actorDid")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            let dev = signed
                                .pointer("/body/actorDeviceId")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            if actor == req.requester_did {
                                if let Ok(key) = self
                                    .pds_device_key(session_token, &mut temp_peer_map, actor, dev)
                                    .await
                                {
                                    if let Ok((vbody, rdigest)) =
                                        chat_wire::verify_signed_mutation_body_and_digest(
                                            signed,
                                            SignedMutationKind::LeaveCancellation,
                                            &key,
                                        )
                                    {
                                        if vbody["conversationId"].as_str() == Some(cid)
                                            && self
                                                .verify_control_entry_receipt(
                                                    session_token,
                                                    sequencer_did,
                                                    cid,
                                                    entry,
                                                    &vbody,
                                                    &rdigest,
                                                )
                                                .await
                                                .is_ok()
                                        {
                                            req.cancelled = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if max_page_seq <= after_seq || max_page_seq >= before_seq {
                break;
            }
            after_seq = max_page_seq;
        }
        Ok(found_req)
    }

    /// Applies `convo`'s ordered entries past its cursor ([`Self::apply_conversation_entries`]).
    /// An entry that does not verify or apply stops the pass with its error after the applied
    /// prefix is finished as any pass is ([`Self::finish_entry_pass`]): the cursor and the
    /// acknowledgement both stay just below that entry.
    pub(crate) async fn sync_conversation_entries(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &ConversationRow,
    ) -> Result<u32, MLSError> {
        let cid = &convo.conversation_id;
        let _guard = self.room_sync.acquire(cid).await;
        let Some(ref convo) = self.require_db_mls()?.backend().get_conversation(cid)? else {
            return Ok(0);
        };
        let (applied, _) = self
            .read_room_entries_locked(session_token, canonical_dev_id, signer, convo)
            .await?;
        Ok(applied)
    }

    async fn read_room_entries_locked(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &ConversationRow,
    ) -> Result<(u32, Option<Value>), MLSError> {
        let mut pass = EntryPass {
            max_seq: convo.last_seq,
            ..EntryPass::default()
        };
        let outcome = self
            .apply_conversation_entries(session_token, canonical_dev_id, signer, convo, &mut pass)
            .await;
        let finished = self.finish_entry_pass(&convo.conversation_id, &pass).await;
        outcome
            .and(finished)
            .map(|()| (pass.applied, pass.conversation_state))
    }

    /// Mint a `blue.catbird.chat.getSubscriptionTicket` ticket bound to the current account/device.
    pub(crate) async fn prepare_subscription_ticket_impl(&self) -> Result<Value, MLSError> {
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let inv = self
            .ds_signed_get(
                &session_token,
                &canonical_dev_id,
                "blue.catbird.chat.getConversations",
                &[
                    ("actorDeviceId", &canonical_dev_id),
                    ("limit", "1"),
                    ("supportedProtocolVersions", "1"),
                    ("supportedProtocolVersions", "2"),
                ],
                &signer,
            )
            .await?;
        let sid = inv
            .get("inventorySessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                MLSError::Internal("getConversations missing inventorySessionId".into())
            })?;
        let event_cursor = inv
            .get("snapshotEventCursor")
            .and_then(Value::as_str)
            .unwrap_or("0")
            .to_owned();
        let req_body = serde_json::to_vec(&json!({
            "actorDeviceId": canonical_dev_id,
            "inventorySessionId": sid,
            "supportedProtocolVersions": ["1", "2"],
        }))
        .map_err(|e| MLSError::Internal(e.to_string()))?;
        let resp_bytes = self
            .ds_post_json(
                &session_token,
                "blue.catbird.chat.getSubscriptionTicket",
                req_body,
            )
            .await?;
        let mut out: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| MLSError::Internal(format!("parse getSubscriptionTicket: {e}")))?;
        if let Some(obj) = out.as_object_mut() {
            obj.entry("eventCursor")
                .or_insert_with(|| Value::String(event_cursor));
        }
        Ok(out)
    }

    /// Consume a live `subscribeEvents` frame (`WP-1` 0-RTT inline `messageAvailableEvent.entry`
    /// with gap/omitted fallback to `sync_conversation_impl`).
    pub(crate) async fn ingest_live_event_impl(&self, raw_json: &str) -> Result<Value, MLSError> {
        const MAX_EVENT_FRAME_BYTES: usize = 64 * 1024;
        const MAX_INLINE_ENTRY_BYTES: usize = 32 * 1024;

        if raw_json.is_empty() || raw_json.len() > MAX_EVENT_FRAME_BYTES {
            return Err(MLSError::invalid_input(
                "live event frame is empty or exceeds 64 KiB",
            ));
        }
        let frame: Value = serde_json::from_str(raw_json)
            .map_err(|e| MLSError::invalid_input(format!("invalid live event JSON: {e}")))?;
        let payload = frame
            .get("payload")
            .filter(|v| v.is_object())
            .unwrap_or(&frame);
        let event_type = payload
            .get("$type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        if event_type.ends_with("typingEvent") {
            let cid = payload
                .get("conversationId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let sender_did = payload
                .pointer("/signedTyping/body/actorDid")
                .or_else(|| payload.get("actorDid"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let is_typing = payload
                .pointer("/signedTyping/body/isTyping")
                .or_else(|| payload.get("isTyping"))
                .and_then(Value::as_bool);
            return Ok(json!({
                "eventType": event_type,
                "conversationId": cid,
                "applied": 0u32,
                "usedInlineEntry": false,
                "typingSenderDid": sender_did,
                "isTyping": is_typing,
            }));
        }
        if event_type.ends_with("watermarkEvent") {
            return Ok(json!({
                "eventType": event_type,
                "conversationId": Value::Null,
                "applied": 0u32,
                "usedInlineEntry": false,
            }));
        }
        if event_type.ends_with("joinRequestEvent") {
            let cid = payload
                .get("conversationId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let join_request_id = payload
                .get("joinRequestId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let kind = payload
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let requester_did = payload
                .get("requesterDid")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let applied = if kind == "approved"
                && requester_did.as_deref() == Some(self.account_did.as_str())
            {
                self.sync_impl().await?
            } else {
                0
            };
            return Ok(json!({
                "eventType": event_type,
                "conversationId": cid,
                "joinRequestId": join_request_id,
                "joinRequestKind": kind,
                "requesterDid": requester_did,
                "applied": applied,
                "usedInlineEntry": false,
            }));
        }

        if event_type.ends_with("messageAvailableEvent") {
            let raw_cid = payload
                .get("conversationId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    MLSError::invalid_input("messageAvailableEvent missing conversationId")
                })?;
            let convo_uuid = uuid_v4(raw_cid).ok_or_else(|| {
                MLSError::invalid_input("messageAvailableEvent conversationId must be UUIDv4")
            })?;
            let cid = convo_uuid.hyphenated().to_string();
            let event_seq = payload
                .get("seq")
                .and_then(Value::as_i64)
                .filter(|s| *s >= 1)
                .ok_or_else(|| {
                    MLSError::invalid_input("messageAvailableEvent missing valid seq")
                })?;

            let (session_token, canonical_dev_id) = self.require_live_session()?;
            let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
            let guard = self.room_sync.acquire(&cid).await;
            let db = self.require_db_mls()?;
            let Some(convo) = db.backend().get_conversation(&cid)? else {
                drop(guard);
                let applied = self.sync_conversation_impl(&cid).await?;
                return Ok(json!({
                    "eventType": event_type,
                    "conversationId": cid,
                    "applied": applied,
                    "usedInlineEntry": false,
                }));
            };
            if self.is_conversation_closed(&cid)? || self.is_retired(&convo)? {
                drop(guard);
                let applied = self.sync_conversation_impl(&cid).await?;
                return Ok(json!({
                    "eventType": event_type,
                    "conversationId": cid,
                    "applied": applied,
                    "usedInlineEntry": false,
                }));
            }
            if event_seq <= convo.last_seq {
                return Ok(json!({
                    "eventType": event_type,
                    "conversationId": cid,
                    "applied": 0u32,
                    "usedInlineEntry": true,
                }));
            }

            let expected_seq = convo.last_seq.max(0).saturating_add(1);
            if event_seq == expected_seq {
                if let Some(raw_entry) = payload.get("entry").filter(|v| v.is_object()) {
                    let entry_bytes_len = serde_json::to_vec(raw_entry)
                        .map(|b| b.len())
                        .unwrap_or(usize::MAX);
                    let entry_type = raw_entry.get("$type").and_then(Value::as_str).unwrap_or("");
                    let is_inline_app = entry_bytes_len <= MAX_INLINE_ENTRY_BYTES
                        && (entry_type.is_empty()
                            || entry_type.ends_with("applicationEntry")
                            || entry_type.ends_with("applicationMessageEntry"))
                        && raw_entry.get("payloadPruned").and_then(Value::as_bool) != Some(true);
                    if is_inline_app {
                        let mut entry_val = raw_entry.clone();
                        if entry_val.get("sequencerReceipt").is_none() {
                            if let Some(rcpt) =
                                payload.get("sequencerReceipt").filter(|v| v.is_object())
                            {
                                if let Some(obj) = entry_val.as_object_mut() {
                                    obj.insert("sequencerReceipt".to_string(), rcpt.clone());
                                }
                            }
                        }
                        if entry_val.get("seq").and_then(Value::as_i64) != Some(event_seq)
                            || entry_val
                                .get("conversationId")
                                .and_then(Value::as_str)
                                .is_some_and(|ecid| ecid != cid)
                        {
                            return Err(MLSError::Cryptography(
                                "WP-1 inline entry seq or conversationId mismatch".into(),
                            ));
                        }
                        let mut pass = EntryPass {
                            max_seq: convo.last_seq,
                            ..EntryPass::default()
                        };
                        self.apply_fetched_entries(
                            &session_token,
                            &canonical_dev_id,
                            &signer,
                            &convo,
                            vec![entry_val],
                            &mut pass,
                        )
                        .await?;
                        // Intentionally skip standalone `acknowledgeEntries` HTTP POST on 0-RTT
                        // push so WP-1 stays 0-RTT and WP-3 piggybacks the ACK on reply.
                        if pass.saw_c33_accept && !pass.was_closed && !pass.was_retired {
                            let _ = self.archive_accepted_opening_messages(&cid).await;
                        }
                        return Ok(json!({
                            "eventType": event_type,
                            "conversationId": cid,
                            "applied": pass.applied,
                            "usedInlineEntry": true,
                        }));
                    }
                }
            }

            drop(guard);
            let applied = self.sync_conversation_impl(&cid).await?;
            return Ok(json!({
                "eventType": event_type,
                "conversationId": cid,
                "applied": applied,
                "usedInlineEntry": false,
            }));
        }

        if let Some(cid) = payload
            .get("conversationId")
            .and_then(Value::as_str)
            .and_then(uuid_v4)
            .map(|u| u.hyphenated().to_string())
        {
            let applied = self.sync_conversation_impl(&cid).await?;
            return Ok(json!({
                "eventType": event_type,
                "conversationId": cid,
                "applied": applied,
                "usedInlineEntry": false,
            }));
        }
        let applied = self.sync_impl().await?;
        Ok(json!({
            "eventType": event_type,
            "conversationId": Value::Null,
            "applied": applied,
            "usedInlineEntry": false,
        }))
    }

    /// The end of an entry pass, over the entries it applied: the accepted opening's archive and
    /// the acknowledgement up to the last applied entry. Nothing is acknowledged once the pass
    /// ended this device's access: removed, closed, or retired by a reset.
    async fn finish_entry_pass(&self, cid: &str, pass: &EntryPass) -> Result<(), MLSError> {
        let ended = pass.was_closed || pass.was_retired;
        if pass.saw_c33_accept && !ended {
            let _ = self.archive_accepted_opening_messages(cid).await;
        }
        // A previous inline push or legacy send may have advanced the durable cursor
        // without an ACK. A successful empty read can retire that debt on an idle room.
        if pass.max_seq >= 1 && (pass.applied > 0 || pass.caught_up) && !pass.was_kicked && !ended {
            self.acknowledge_entries_up_to_impl(cid, pass.max_seq)
                .await?;
        }
        Ok(())
    }

    /// Every entry of `convo` past its cursor, in seq order, each verified before any effect and
    /// recorded in `pass` as it applies. Returns at the first that does not verify or apply.
    async fn apply_conversation_entries(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &ConversationRow,
        pass: &mut EntryPass,
    ) -> Result<(), MLSError> {
        let cid = convo.conversation_id.as_str();
        if self.is_conversation_closed(cid)?
            || uuid::Uuid::parse_str(cid)
                .ok()
                .filter(|u| u.get_version_num() == 4)
                .is_none()
        {
            return Ok(());
        }

        let deletions_cursor_key = format!("deletions_cursor:{cid}");
        let mut deletions_after = self
            .require_db_mls()?
            .backend()
            .get_account_meta(&deletions_cursor_key)?
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|c| *c >= 0)
            .unwrap_or(0);

        // Paginate `blue.catbird.chat.getEntries` up to 50 pages of 100 entries (`I2`),
        // requesting inline `conversationState` (`WP-2`) with explicit `deletionsAfter` so
        // `>100` `accountDeletions` never trigger `400 PaginationRequired`.
        let mut cursor_after_seq = convo.last_seq.max(0);
        let mut legacy_query = false;
        let mut all_raw_entries: Vec<Value> = Vec::new();
        for page_index in 0..50 {
            let after_seq_str = cursor_after_seq.to_string();
            let deletions_after_str = deletions_after.to_string();
            let query_pairs = [
                ("actorDeviceId", canonical_dev_id),
                ("afterSeq", &after_seq_str),
                ("conversationId", cid),
                ("limit", "100"),
                ("deletionsAfter", &deletions_after_str),
                ("includeState", "true"),
            ];
            let endpoint = "blue.catbird.chat.getEntries";
            let minimal = &query_pairs[..4];
            let query = if legacy_query || page_index > 0 {
                minimal
            } else {
                &query_pairs
            };
            let resp = if page_index > 0 && page_index + 1 < 50 {
                // Only after `hasMore` was true on a prior page, overlap a 1-token lookahead
                // mint for the next `getEntries` page with the active page fetch.
                let (resp, _) = futures_util::future::join(
                    self.ds_signed_get(session_token, canonical_dev_id, endpoint, query, signer),
                    self.warm_service_auth_tokens(session_token, endpoint, 1),
                )
                .await;
                resp?
            } else {
                match self
                    .ds_signed_get(session_token, canonical_dev_id, endpoint, query, signer)
                    .await
                {
                    Err(error)
                        if !legacy_query
                            && page_index == 0
                            && matches!(&error, MLSError::Internal(msg) if msg.starts_with("GET blue.catbird.chat.getEntries returned HTTP 400: "))
                            && refusal_code(&error).as_deref() == Some("InvalidRequest") =>
                    {
                        // Pre-WP-2 services reject unknown query fields before admitting a read.
                        legacy_query = true;
                        self.ds_signed_get(
                            session_token,
                            canonical_dev_id,
                            endpoint,
                            minimal,
                            signer,
                        )
                        .await?
                    }
                    result => result?,
                }
            };
            let page_has_more = page_index + 1 < 50
                && resp
                    .get("entries")
                    .and_then(|v| v.as_array())
                    .is_some_and(|entries| {
                        if entries.is_empty() {
                            return false;
                        }
                        let has_more = resp
                            .get("hasMore")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(entries.len() >= 100);
                        let page_max_seq = entries
                            .iter()
                            .filter_map(|e| e.get("seq").and_then(|s| s.as_i64()))
                            .max()
                            .unwrap_or(cursor_after_seq);
                        let next_after = resp
                            .get("nextAfterSeq")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(page_max_seq);
                        has_more && next_after > cursor_after_seq
                    });
            let standalone_state;
            let state = if legacy_query && page_index == 0 {
                standalone_state = match self
                    .ds_signed_get(
                        session_token,
                        canonical_dev_id,
                        "blue.catbird.chat.getConversationState",
                        &[
                            ("actorDeviceId", canonical_dev_id),
                            ("conversationId", cid),
                            ("deletionsAfter", &deletions_after_str),
                        ],
                        signer,
                    )
                    .await
                {
                    Ok(state) => Some(state),
                    Err(error) if is_removal_refusal(&error) => None,
                    Err(error) => return Err(error),
                };
                standalone_state.as_ref()
            } else {
                resp.get("conversationState").filter(|v| v.is_object())
            };
            if let Some(cs) = state {
                pass.conversation_state = Some(cs.clone());
                let verify_snapshot_deletions = async {
                    let mut all_del_verified = true;
                    let mut verified_del_watermark = deletions_after;
                    let mut page_after = deletions_after;
                    let mut page = cs;
                    let mut overflow;
                    for page_index in 0..=50 {
                        let (entries, next) = deletion_inventory_page(page, page_after)?;
                        for (seq, entry) in entries {
                            match self
                                .process_account_deletion_impl(
                                    session_token,
                                    cid,
                                    &convo.sequencer_did,
                                    entry,
                                    seq,
                                )
                                .await
                            {
                                Ok(None) if all_del_verified => verified_del_watermark = seq,
                                Ok(None) => {}
                                Ok(Some(_)) => all_del_verified = false,
                                Err(error) => {
                                    tracing::warn!(cid, seq, %error, "WP-2 snapshot deletion verification deferred");
                                    all_del_verified = false;
                                }
                            }
                        }
                        let Some(next_after) = next else { break };
                        if page_index == 50 {
                            break;
                        }
                        page_after = next_after;
                        let next_str = next_after.to_string();
                        overflow = match self
                            .ds_signed_get(
                                session_token,
                                canonical_dev_id,
                                "blue.catbird.chat.getConversationState",
                                &[
                                    ("actorDeviceId", canonical_dev_id),
                                    ("conversationId", cid),
                                    ("deletionsAfter", &next_str),
                                ],
                                signer,
                            )
                            .await
                        {
                            Ok(extra) => extra,
                            Err(error) => {
                                tracing::warn!(cid, %error, "WP-2 overflow deletion page fetch deferred");
                                break;
                            }
                        };
                        page = &overflow;
                    }
                    Ok::<i64, MLSError>(verified_del_watermark)
                };
                let has_snapshot_deletions = cs
                    .get("accountDeletions")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| !a.is_empty());
                let verified_del_watermark = if page_has_more && has_snapshot_deletions {
                    let (res, _) = futures_util::future::join(
                        verify_snapshot_deletions,
                        self.warm_service_auth_tokens(session_token, endpoint, 1),
                    )
                    .await;
                    res?
                } else {
                    verify_snapshot_deletions.await?
                };
                if verified_del_watermark > deletions_after {
                    deletions_after = self.require_db_mls()?.write_tx(|tx| {
                        let durable = tx
                            .get_account_meta(&deletions_cursor_key)?
                            .and_then(|cursor| cursor.parse::<i64>().ok())
                            .unwrap_or(0);
                        let next = durable.max(verified_del_watermark);
                        tx.put_account_meta(&deletions_cursor_key, &next.to_string(), now_ms())?;
                        Ok(next)
                    })?;
                }
            }
            let Some(page_entries) = resp.get("entries").and_then(|v| v.as_array()) else {
                break;
            };
            if page_entries.is_empty() {
                pass.caught_up = all_raw_entries.is_empty();
                break;
            }
            if page_entries.len() > 100 {
                return Err(MLSError::Cryptography(
                    "getEntries exceeded the requested page limit".into(),
                ));
            }
            // A behind device can receive a genuine erasure even when its intervening
            // entries are unavailable. Apply that independent proof before another
            // page, an unrelated key lookup, or ordered MLS processing can fail.
            // Only the ordered pass below advances the local cursor or acknowledges.
            let mut deletions: Vec<_> = page_entries
                .iter()
                .filter(|entry| entry["$type"].as_str() == Some(ACCOUNT_DELETED_ENTRY_KIND))
                .filter_map(|entry| {
                    let seq = entry["seq"].as_i64().filter(|seq| *seq > 0)?;
                    Some((seq, entry))
                })
                .collect();
            deletions.sort_by_key(|(seq, _)| *seq);
            let verify_standalone_deletions = async {
                for (seq, entry) in &deletions {
                    if let Err(error) = self
                        .process_account_deletion_impl(
                            session_token,
                            cid,
                            &convo.sequencer_did,
                            entry,
                            *seq,
                        )
                        .await
                    {
                        tracing::warn!(cid, seq, %error, "standalone deletion verification deferred");
                    }
                }
            };
            if page_has_more && !deletions.is_empty() {
                futures_util::future::join(
                    verify_standalone_deletions,
                    self.warm_service_auth_tokens(session_token, endpoint, 1),
                )
                .await;
            } else {
                verify_standalone_deletions.await;
            }
            let page_max_seq = page_entries
                .iter()
                .filter_map(|e| e.get("seq").and_then(|s| s.as_i64()))
                .max()
                .unwrap_or(cursor_after_seq);
            all_raw_entries.extend(page_entries.iter().cloned());
            let has_more = resp
                .get("hasMore")
                .and_then(|v| v.as_bool())
                .unwrap_or(page_entries.len() >= 100);
            let next_after = resp
                .get("nextAfterSeq")
                .and_then(|v| v.as_i64())
                .unwrap_or(page_max_seq);
            if !has_more || next_after <= cursor_after_seq {
                break;
            }
            cursor_after_seq = next_after;
        }
        if all_raw_entries.is_empty() {
            return Ok(());
        }
        self.apply_fetched_entries(
            session_token,
            canonical_dev_id,
            signer,
            convo,
            all_raw_entries,
            pass,
        )
        .await
    }

    async fn apply_fetched_entries(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        convo: &ConversationRow,
        all_raw_entries: Vec<Value>,
        pass: &mut EntryPass,
    ) -> Result<(), MLSError> {
        let cid = convo.conversation_id.as_str();

        let mut sorted_entries = all_raw_entries;
        sorted_entries.sort_by_key(|e| e.get("seq").and_then(|s| s.as_i64()).unwrap_or(0));
        let mut expected_next_seq = convo
            .last_seq
            .max(0)
            .checked_add(1)
            .ok_or_else(|| MLSError::Cryptography("conversation sequence exhausted".into()))?;

        let db = self.require_db_mls()?;
        let is_channel_entry_sync = db
            .backend()
            .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
            .as_deref()
            == Some("channel");
        let mut candidate_dids = BTreeMap::new();
        let mut deleting_dids = BTreeSet::new();
        for entry in &sorted_entries {
            chat_wire::collect_dids_from_json(entry, &mut candidate_dids);
            if entry.get("$type").and_then(Value::as_str) == Some(ACCOUNT_DELETED_ENTRY_KIND) {
                if let Some(did) = entry["deletedDid"].as_str() {
                    deleting_dids.insert(did.to_owned());
                }
            }
        }
        let has_non_application = sorted_entries.iter().any(|entry| {
            let et = entry
                .get("$type")
                .or_else(|| entry.get("entryKind"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if et == ACCOUNT_DELETED_ENTRY_KIND || et.ends_with("directRequestAcceptanceEntry") {
                return true;
            }
            let sr = entry.get("signedRequest").unwrap_or(entry);
            let bd = sr.get("body").unwrap_or(sr);
            let bt = bd.get("$type").and_then(Value::as_str).unwrap_or("");
            if bt.ends_with("directRequestAcceptanceBody") {
                return true;
            }
            !(et.ends_with("applicationMessageEntry")
                || et.ends_with("applicationEntry")
                || bt.ends_with("applicationSendBody")
                || bd.get("applicationMessage").is_some()
                || entry.get("applicationMessage").is_some())
        });
        if has_non_application && !is_channel_entry_sync {
            if let Ok(roster) = self.cached_epoch_roster(&convo.group_id, convo.epoch) {
                for d in roster.member_dids {
                    candidate_dids.insert(d, ());
                }
            }
        }
        let mut claimed_app_devices: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if !has_non_application {
            for entry in &sorted_entries {
                let sr = entry.get("signedRequest").unwrap_or(entry);
                let bd = sr.get("body").unwrap_or(sr);
                if let (Some(adid), Some(adev)) = (
                    bd.get("actorDid").and_then(Value::as_str),
                    bd.get("actorDeviceId").and_then(Value::as_str),
                ) {
                    claimed_app_devices
                        .entry(adid.to_owned())
                        .or_default()
                        .insert(adev.to_owned());
                }
            }
        }
        let cache_now = now_ms();
        let mut peer_map: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
        let mut channel_pds_authoritative_failures: BTreeMap<String, String> = BTreeMap::new();
        for did in candidate_dids.keys() {
            if !has_non_application && !deleting_dids.contains(did) {
                let cached_hit = self
                    .pds_device_key_cache
                    .borrow()
                    .get(did)
                    .filter(|c| {
                        crate::security_policy::is_pds_device_key_cache_fresh(
                            cache_now,
                            c.verified_at_ms,
                        ) && claimed_app_devices.get(did).is_none_or(|devs| {
                            devs.iter()
                                .all(|req_dev| c.pairs.iter().any(|(d, _)| d == req_dev))
                        })
                    })
                    .map(|c| c.pairs.clone());
                if let Some(pairs) = cached_hit {
                    peer_map.insert(did.clone(), pairs);
                    continue;
                }
            }
            match self
                .fetch_peer_device_keys_via_pds(session_token, did, false)
                .await
            {
                Ok(pairs) => {
                    peer_map.insert(did.clone(), pairs);
                }
                Err(error) if deleting_dids.contains(did) => {
                    tracing::warn!(%did, %error, "deleted account PDS keys unavailable; retaining deletion evidence");
                    peer_map.insert(did.clone(), Vec::new());
                }
                Err(MLSError::InsufficientPermissions { operation: reason })
                | Err(MLSError::Cryptography(reason))
                    if is_channel_entry_sync =>
                {
                    channel_pds_authoritative_failures.insert(did.clone(), reason);
                    peer_map.insert(did.clone(), Vec::new());
                }
                Err(error) => return Err(error),
            }
        }

        let sync_pass = SyncPass {
            session_token,
            canonical_dev_id,
            signer,
            cid,
            batch: &sorted_entries,
        };

        struct PreparedBatchAppEntry<'a> {
            entry_seq: i64,
            msg_id: &'a str,
            expected_rcpt_entry_id: &'a str,
            verified_body: Value,
            rcpt_val: &'a Value,
            rcpt_key: Vec<u8>,
            ct_bytes: Vec<u8>,
            peer_counter: Option<(i64, i64, String, String, u64)>,
            ts: i64,
        }

        const MAX_APP_BATCH: usize = 64;
        let mut receipt_key_cache: std::collections::HashMap<String, Vec<u8>> =
            std::collections::HashMap::new();
        let mut entry_idx = 0usize;

        while entry_idx < sorted_entries.len() {
            // Contiguous normal unpruned `applicationEntry` fast-path: coalesce up to 64 messages
            // into ONE OPFS `db.write_tx` + ONE `MlsGroup::load` with per-message SQLite SAVEPOINT
            // isolation so any error or permanent undecryptable gap rolls back only that message
            // while committing the valid prefix identically to sequential transactions.
            let mut app_batch: Vec<PreparedBatchAppEntry<'_>> = Vec::new();
            let cached_local_coords = self.local_coordinates(cid).ok().flatten();
            let parsed_local_coords = cached_local_coords.as_ref().and_then(|local| {
                let epoch = local["epoch"].as_i64()?;
                let gen = local["generation"].as_i64()?;
                let gch = chat_wire::json_bytes(&local["groupContextHash"]).ok()?;
                let ctag = chat_wire::json_bytes(&local["confirmationTag"]).ok()?;
                Some((epoch, gen, gch, ctag))
            });
            let coords_unparseable = cached_local_coords.is_some() && parsed_local_coords.is_none();

            if !coords_unparseable {
                let mut look_idx = entry_idx;
                let mut look_expected_seq = expected_next_seq;
                while look_idx < sorted_entries.len() && app_batch.len() < MAX_APP_BATCH {
                    let cand = &sorted_entries[look_idx];
                    let Some(cand_seq) =
                        cand.get("seq").and_then(Value::as_i64).filter(|s| *s >= 1)
                    else {
                        break;
                    };
                    if cand_seq != look_expected_seq {
                        break;
                    }
                    let Some(next_look_seq) = look_expected_seq.checked_add(1) else {
                        break;
                    };
                    let cand_type = cand
                        .get("$type")
                        .or_else(|| cand.get("entryKind"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if cand_type == ACCOUNT_DELETED_ENTRY_KIND
                        || cand_type.ends_with("directRequestAcceptanceEntry")
                    {
                        break;
                    }
                    let cand_signed = cand.get("signedRequest").unwrap_or(cand);
                    let cand_raw_body = cand_signed.get("body").unwrap_or(cand_signed);
                    let cand_body_type = cand_raw_body
                        .get("$type")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if cand_body_type.ends_with("directRequestAcceptanceBody") {
                        break;
                    }
                    let cand_is_app = cand_type.ends_with("applicationMessageEntry")
                        || cand_type.ends_with("applicationEntry")
                        || cand_body_type.ends_with("applicationSendBody")
                        || cand_raw_body.get("applicationMessage").is_some()
                        || cand.get("applicationMessage").is_some();
                    if !cand_is_app
                        || cand.get("payloadPruned").and_then(Value::as_bool) == Some(true)
                    {
                        break;
                    }
                    let cand_msg_id = cand_raw_body
                        .get("messageId")
                        .or_else(|| cand.get("messageId"))
                        .or_else(|| cand.get("entryId"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if cand_msg_id.is_empty() {
                        break;
                    }
                    if is_channel_entry_sync {
                        if let (Some(adid), Some(adev)) = (
                            cand_raw_body.get("actorDid").and_then(Value::as_str),
                            cand_raw_body.get("actorDeviceId").and_then(Value::as_str),
                        ) {
                            let d1_failed = db
                                .backend()
                                .get_account_meta(
                                    &catbird_mls::client::channel_scaling::channel_d1_state_key(cid),
                                )
                                .ok()
                                .flatten()
                                .and_then(|raw| {
                                    serde_json::from_str::<
                                        catbird_mls::client::channel_scaling::ChannelD1VerificationState,
                                    >(&raw)
                                    .ok()
                                })
                                .is_some_and(|st| st.is_leaf_failed(adid, adev).is_some());
                            if d1_failed || channel_pds_authoritative_failures.contains_key(adid) {
                                break;
                            }
                        }
                    }
                    let Ok(verified_body) =
                        verify_application_body(cand_signed, cand, &peer_map, cid, cand_msg_id)
                    else {
                        break;
                    };
                    let Some(rcpt_val) = cand.get("sequencerReceipt").filter(|v| v.is_object())
                    else {
                        break;
                    };
                    // Fast prior coordinate check; fall back to single-entry path on WrongEpoch or fork.
                    if let Some((local_epoch, local_gen, ref local_gch, ref local_ctag)) =
                        parsed_local_coords
                    {
                        let Ok(prior) = chat_wire::canonicalize_wire_coordinate(
                            &verified_body["prior"],
                            Some(cid),
                        ) else {
                            break;
                        };
                        let Some(prior_epoch) = prior["epoch"].as_i64() else {
                            break;
                        };
                        if prior_epoch > local_epoch {
                            break;
                        }
                        if prior_epoch == local_epoch {
                            if prior["generation"].as_i64() != Some(local_gen) {
                                break;
                            }
                            let Ok(prior_gch) = chat_wire::json_bytes(&prior["groupContextHash"])
                            else {
                                break;
                            };
                            let Ok(prior_ctag) = chat_wire::json_bytes(&prior["confirmationTag"])
                            else {
                                break;
                            };
                            if &prior_gch != local_gch || &prior_ctag != local_ctag {
                                break;
                            }
                        }
                    }
                    let Ok(kid) = chat_wire::sequencer_receipt_kid(&convo.sequencer_did, rcpt_val)
                    else {
                        break;
                    };
                    let rcpt_cache_key = format!("{}|{kid}", convo.sequencer_did);
                    let rcpt_key = if let Some(cached_k) = receipt_key_cache.get(&rcpt_cache_key) {
                        cached_k.clone()
                    } else {
                        let Ok(fetched_k) = self
                            .fetch_sequencer_receipt_key_sec1(
                                session_token,
                                &convo.sequencer_did,
                                kid,
                            )
                            .await
                        else {
                            break;
                        };
                        receipt_key_cache.insert(rcpt_cache_key, fetched_k.clone());
                        fetched_k
                    };
                    let evidence_key = format!("native.message:{cid}:{cand_msg_id}");
                    if db.backend().get_message(cand_msg_id)?.is_some()
                        && db.backend().get_labyrinth_state(&evidence_key)?.is_some()
                    {
                        break;
                    }
                    let journal_key =
                        crate::wasm_client_mutations::pending_send_key(cid, cand_msg_id);
                    if db.backend().get_account_meta(&journal_key)?.is_some() {
                        break;
                    }
                    let peer_counter = {
                        let sender_did = verified_body["actorDid"].as_str().unwrap_or_default();
                        let sender_device_id =
                            verified_body["actorDeviceId"].as_str().unwrap_or_default();
                        if sender_did == self.account_did && sender_device_id == canonical_dev_id {
                            None
                        } else {
                            let Some(send_counter) = verified_body["sendCounter"].as_u64() else {
                                break;
                            };
                            let Some(generation) = verified_body["prior"]["generation"].as_i64()
                            else {
                                break;
                            };
                            let Some(epoch) = verified_body["prior"]["epoch"].as_i64() else {
                                break;
                            };
                            Some((
                                generation,
                                epoch,
                                sender_did.to_owned(),
                                sender_device_id.to_owned(),
                                send_counter,
                            ))
                        }
                    };
                    let app_obj = verified_body
                        .get("applicationMessage")
                        .or_else(|| cand.get("applicationMessage"))
                        .unwrap_or(cand);
                    let Some(bytes_val) = app_obj.get("bytes").or_else(|| cand.get("ciphertext"))
                    else {
                        break;
                    };
                    let Ok(ct_bytes) = chat_wire::json_bytes(bytes_val) else {
                        break;
                    };
                    let expected_rcpt_entry_id = cand
                        .get("entryId")
                        .and_then(Value::as_str)
                        .unwrap_or(cand_msg_id);
                    app_batch.push(PreparedBatchAppEntry {
                        entry_seq: cand_seq,
                        msg_id: cand_msg_id,
                        expected_rcpt_entry_id,
                        verified_body,
                        rcpt_val,
                        rcpt_key,
                        ct_bytes,
                        peer_counter,
                        ts: now_ms(),
                    });
                    look_idx += 1;
                    look_expected_seq = next_look_seq;
                }
            }

            if !app_batch.is_empty() {
                type BatchStopError = (usize, MLSError, Option<(&'static str, i64)>);
                let conn_ref = db.backend();
                let (applied_in_tx, stopped): (usize, Option<BatchStopError>) =
                    db.write_tx(|tx| {
                        let mut c = tx
                            .get_conversation(cid)?
                            .ok_or_else(|| MLSError::group_not_found(cid))?;
                        let group_id_hex = hex::encode(&c.group_id);
                        let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
                        let mut group =
                            MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                                .ok_or_else(|| MLSError::group_not_found(cid))?;
                        let expected_member_dids =
                            crate::wasm_client_mutations::member_root_dids(&group)?;
                        let mut verified_leaves: std::collections::HashMap<
                            Vec<u8>,
                            (String, String, Vec<u8>),
                        > = std::collections::HashMap::new();

                        let mut applied_count = 0usize;
                        let mut convo_dirty = false;
                        for (batch_i, item) in app_batch.iter().enumerate() {
                            if let Some((
                                generation,
                                epoch,
                                ref sender_did,
                                ref sender_device_id,
                                send_counter,
                            )) = item.peer_counter
                            {
                                let key = chat_wire::peer_send_counter_key(
                                    cid,
                                    generation,
                                    epoch,
                                    sender_did,
                                    sender_device_id,
                                );
                                let last = tx.get_account_meta(&key)?;
                                if let Err(err) = chat_wire::verify_next_peer_send_counter(
                                    last.as_deref(),
                                    send_counter,
                                ) {
                                    if convo_dirty {
                                        tx.upsert_conversation(&c)?;
                                    }
                                    return Ok((applied_count, Some((batch_i, err, None))));
                                }
                            }

                            conn_ref
                                .exec_raw("SAVEPOINT app_msg")
                                .map_err(|e| MLSError::Internal(e.to_string()))?;
                            let entry_input = ApplicationEntryInput {
                                entry_seq: item.entry_seq,
                                msg_id: item.msg_id,
                                expected_rcpt_entry_id: item.expected_rcpt_entry_id,
                                verified_body: &item.verified_body,
                                rcpt_val: item.rcpt_val,
                                rcpt_key: item.rcpt_key.as_slice(),
                                ct_bytes: item.ct_bytes.as_slice(),
                                peer_counter: item.peer_counter.as_ref(),
                                ts: item.ts,
                            };
                            let mut lookup = ApplicationVerificationLookup {
                                cid,
                                account_did: &self.account_did,
                                peer_map: &peer_map,
                                group_id_hex: &group_id_hex,
                                expected_member_dids: Some(expected_member_dids.as_slice()),
                                verified_leaves: Some(&mut verified_leaves),
                            };
                            let step_res = verify_and_persist_application_entry(
                                tx,
                                &provider,
                                &mut group,
                                &mut c,
                                &entry_input,
                                &mut lookup,
                            );

                            match step_res {
                                Ok(()) => {
                                    convo_dirty = true;
                                    conn_ref
                                        .exec_raw("RELEASE SAVEPOINT app_msg")
                                        .map_err(|e| MLSError::Internal(e.to_string()))?;
                                    applied_count += 1;
                                }
                                Err((err, undecryptable)) => {
                                    let _ = conn_ref.exec_raw("ROLLBACK TO SAVEPOINT app_msg");
                                    let _ = conn_ref.exec_raw("RELEASE SAVEPOINT app_msg");
                                    if convo_dirty {
                                        tx.upsert_conversation(&c)?;
                                    }
                                    return Ok((
                                        applied_count,
                                        Some((batch_i, err, undecryptable)),
                                    ));
                                }
                            }
                        }
                        if convo_dirty {
                            tx.upsert_conversation(&c)?;
                        }
                        Ok((applied_count, None))
                    })?;

                if applied_in_tx > 0 {
                    entry_idx += applied_in_tx;
                    expected_next_seq = expected_next_seq
                        .checked_add(applied_in_tx as i64)
                        .ok_or_else(|| {
                            MLSError::Cryptography("conversation sequence exhausted".into())
                        })?;
                    pass.applied = pass.applied.saturating_add(applied_in_tx as u32);
                    pass.max_seq = pass.max_seq.max(app_batch[applied_in_tx - 1].entry_seq);
                }
                if let Some((failed_i, error, undecryptable)) = stopped {
                    let failed = &app_batch[failed_i];
                    if let Some((reason, epoch)) = undecryptable {
                        let failed_input = ApplicationEntryInput {
                            entry_seq: failed.entry_seq,
                            msg_id: failed.msg_id,
                            expected_rcpt_entry_id: failed.expected_rcpt_entry_id,
                            verified_body: &failed.verified_body,
                            rcpt_val: failed.rcpt_val,
                            rcpt_key: failed.rcpt_key.as_slice(),
                            ct_bytes: failed.ct_bytes.as_slice(),
                            peer_counter: failed.peer_counter.as_ref(),
                            ts: failed.ts,
                        };
                        self.record_undecryptable_application_gap(
                            cid,
                            &failed_input,
                            reason,
                            epoch,
                            &error,
                            &peer_map,
                        )?;
                        entry_idx += 1;
                        expected_next_seq = expected_next_seq.checked_add(1).ok_or_else(|| {
                            MLSError::Cryptography("conversation sequence exhausted".into())
                        })?;
                        pass.max_seq = pass.max_seq.max(failed.entry_seq);
                        pass.applied = pass.applied.saturating_add(1);
                        continue;
                    }
                    return Err(error);
                }
                continue;
            }

            let entry = &sorted_entries[entry_idx];
            entry_idx += 1;
            let entry_seq = entry
                .get("seq")
                .and_then(|v| v.as_i64())
                .filter(|seq| *seq >= 1)
                .ok_or_else(|| {
                    MLSError::Cryptography("conversation entry missing a positive seq".into())
                })?;
            if entry_seq != expected_next_seq {
                return Err(MLSError::Cryptography(format!(
                    "non-contiguous conversation sequence: expected {expected_next_seq}, received {entry_seq}"
                )));
            }
            expected_next_seq = expected_next_seq
                .checked_add(1)
                .ok_or_else(|| MLSError::Cryptography("conversation sequence exhausted".into()))?;
            let entry_type = entry
                .get("$type")
                .or_else(|| entry.get("entryKind"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let signed_req = entry.get("signedRequest").unwrap_or(entry);
            let body = signed_req.get("body").unwrap_or(signed_req);
            let body_type = body.get("$type").and_then(|v| v.as_str()).unwrap_or("");
            let ts = now_ms();
            let is_application = entry_type.ends_with("applicationMessageEntry")
                || entry_type.ends_with("applicationEntry")
                || body_type.ends_with("applicationSendBody")
                || body.get("applicationMessage").is_some()
                || entry.get("applicationMessage").is_some();
            if entry_seq <= convo.last_seq && !is_application {
                // A replayed control entry must not reapply its effects.
                continue;
            }

            if entry_type == ACCOUNT_DELETED_ENTRY_KIND {
                if let Some(del_did) = entry
                    .get("deletedDid")
                    .or_else(|| entry.get("actorDid"))
                    .and_then(Value::as_str)
                {
                    self.pds_device_key_cache.borrow_mut().remove(del_did);
                } else {
                    self.pds_device_key_cache.borrow_mut().clear();
                }
                if let Some(reason) = self
                    .process_account_deletion_impl(
                        session_token,
                        cid,
                        &convo.sequencer_did,
                        entry,
                        entry_seq,
                    )
                    .await?
                {
                    if reason == UnverifiedDeletionReason::SequencerUnverified {
                        return Err(MLSError::Cryptography(
                            "I13: account deletion authority does not verify".into(),
                        ));
                    }
                    if !matches!(
                        reason,
                        UnverifiedDeletionReason::OtherConversation
                            | UnverifiedDeletionReason::Replayed
                    ) {
                        tracing::warn!(
                            cid,
                            entry_seq,
                            ?reason,
                            "account deletion remains quarantined; sync will retry at this entry"
                        );
                        return Err(MLSError::InvalidState("AccountDeletionUnverified".into()));
                    }
                }
                self.require_db_mls()?.write_tx(|tx| {
                    if let Some(mut c) = tx.get_conversation(cid)? {
                        c.last_seq = c.last_seq.max(entry_seq);
                        tx.upsert_conversation(&c)?;
                    }
                    Ok(())
                })?;
                pass.applied = pass.applied.saturating_add(1);
                pass.max_seq = pass.max_seq.max(entry_seq);
                continue;
            }

            if entry_type.ends_with("directRequestAcceptanceEntry")
                || body_type.ends_with("directRequestAcceptanceBody")
            {
                // Contract A: verified before any effect; a failure changes nothing.
                let next = self
                    .verify_synced_direct_request_acceptance(
                        session_token,
                        cid,
                        entry,
                        entry_seq,
                        &peer_map,
                        canonical_dev_id,
                        signer,
                    )
                    .await?;
                let next = serde_json::to_string(&next)?;
                db.write_tx(|tx| {
                    let mut reqs = tx.list_requests(None)?;
                    for r in &mut reqs {
                        if r.conversation_id == cid {
                            r.consent = "accepted".to_string();
                            r.updated_at_ms = ts;
                            tx.upsert_request(r)?;
                        }
                    }
                    tx.put_account_meta(&format!("conversation_coords:{cid}"), &next, ts)?;
                    if let Some(did) = body["actorDid"].as_str() {
                        tx.put_account_meta(
                            &chat_wire::verified_participant_admission_key(cid, did),
                            "true",
                            ts,
                        )?;
                        if let (Some(dev_id), Some(key_id)) =
                            (body["actorDeviceId"].as_str(), body["keyId"].as_str())
                        {
                            tx.put_account_meta(
                                &chat_wire::verified_admitted_device_key(cid, did),
                                &format!("{dev_id}|{key_id}"),
                                ts,
                            )?;
                        }
                        if let Some(mut roster) = stored_roster(tx, cid)? {
                            if let Some(obj) = roster.as_object_mut() {
                                obj.insert(
                                    did.to_owned(),
                                    json!({ "role": "admin", "status": "active" }),
                                );
                            }
                            store_roster(tx, cid, &roster, ts)?;
                        }
                    }
                    if let Some(mut c) = tx.get_conversation(cid)? {
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = ts;
                        tx.upsert_conversation(&c)?;
                    }
                    Ok(())
                })?;
                pass.saw_c33_accept = true;
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }

            if is_application {
                let is_pruned = entry.get("payloadPruned").and_then(Value::as_bool) == Some(true);
                let msg_id = body
                    .get("messageId")
                    .or_else(|| entry.get("messageId"))
                    .or_else(|| entry.get("entryId"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if msg_id.is_empty() {
                    return Err(MLSError::Cryptography(format!(
                        "application entry at seq {entry_seq} has no message id"
                    )));
                }
                // Scheduled `D-1` JIT receive check (`Spec §6.4 #4`, `O12`): on `channel`,
                // quarantine any unpruned inbound application message whose sender leaf already
                // failed `D-1`, failed PDS proof authoritatively, is absent from its proved PDS
                // device directory, or conflicts with its MLS leaf signature key — verifying its
                // `I13` receipt and advancing `last_seq` without attributing/inserting into `messages`.
                if is_channel_entry_sync && !is_pruned {
                    let claimed_did = body["actorDid"].as_str().unwrap_or_default();
                    let claimed_dev = body["actorDeviceId"].as_str().unwrap_or_default();
                    if !claimed_did.is_empty()
                        && !claimed_dev.is_empty()
                        && !deleting_dids.contains(claimed_did)
                    {
                        let d1_key =
                            catbird_mls::client::channel_scaling::channel_d1_state_key(cid);
                        let d1_failed_reason = db
                            .backend()
                            .get_account_meta(&d1_key)?
                            .and_then(|raw| {
                                serde_json::from_str::<
                                    catbird_mls::client::channel_scaling::ChannelD1VerificationState,
                                >(&raw)
                                .ok()
                            })
                            .and_then(|st| {
                                st.is_leaf_failed(claimed_did, claimed_dev)
                                    .map(str::to_owned)
                            });
                        let quarantine_reason: Option<String> = if let Some(reason) =
                            d1_failed_reason
                        {
                            Some(reason)
                        } else if let Some(reason) =
                            channel_pds_authoritative_failures.get(claimed_did)
                        {
                            Some(format!(
                                "O12: sender {claimed_did}#{claimed_dev} PDS device proof failed: {reason}"
                            ))
                        } else {
                            match peer_map
                                .get(claimed_did)
                                .and_then(|devs| devs.iter().find(|(d, _)| d == claimed_dev))
                            {
                                None => Some(format!(
                                    "O12: sender {claimed_did}#{claimed_dev} absent from proved PDS device directory"
                                )),
                                Some((_, pds_key)) => {
                                    let leaf_conflict = self
                                        .cached_epoch_roster(&convo.group_id, convo.epoch)
                                        .ok()
                                        .is_some_and(|r| {
                                            r.leaves_with_keys.iter().any(|(d, dev, sig)| {
                                                d == claimed_did
                                                    && dev == claimed_dev
                                                    && sig.as_slice() != pds_key.as_slice()
                                            })
                                        });
                                    leaf_conflict.then(|| {
                                        format!(
                                            "O12: sender {claimed_did}#{claimed_dev} MLS leaf key conflicts with PDS device key"
                                        )
                                    })
                                }
                            }
                        };
                        if let Some(reason) = quarantine_reason {
                            let rcpt_val = entry
                                .get("sequencerReceipt")
                                .filter(|v| v.is_object())
                                .ok_or_else(|| {
                                    MLSError::Cryptography(format!(
                                        "I13: quarantined channel applicationEntry {msg_id} missing sequencerReceipt"
                                    ))
                                })?;
                            let entry_id = entry
                                .get("entryId")
                                .and_then(Value::as_str)
                                .unwrap_or(msg_id);
                            let rcpt_key = self
                                .receipt_key_for(session_token, &convo.sequencer_did, rcpt_val)
                                .await?;
                            let leaf_sig: Vec<u8> = self
                                .cached_epoch_roster(&convo.group_id, convo.epoch)
                                .ok()
                                .and_then(|r| {
                                    r.leaves_with_keys.into_iter().find_map(|(d, dev, sig)| {
                                        (d == claimed_did && dev == claimed_dev)
                                            .then(|| sig.to_vec())
                                    })
                                })
                                .unwrap_or_default();
                            db.write_tx(|tx| {
                                let mut c = tx
                                    .get_conversation(cid)?
                                    .ok_or_else(|| MLSError::group_not_found(cid))?;
                                let verified = chat_wire::verify_pruned_application_receipt(
                                    rcpt_val,
                                    rcpt_key.as_slice(),
                                    &c.sequencer_did,
                                    cid,
                                    &c.group_id,
                                    entry_id,
                                    entry_seq,
                                )?;
                                if verified.generation != c.generation {
                                    return Err(MLSError::Cryptography(
                                        "I13: quarantined channel entry receipt generation mismatch"
                                            .into(),
                                    ));
                                }
                                let rec =
                                    catbird_mls::client::channel_scaling::ChannelD1QuarantineRecord {
                                        conversation_id: cid.to_owned(),
                                        seq: entry_seq,
                                        entry_id: entry_id.to_owned(),
                                        claimed_sender_did: claimed_did.to_owned(),
                                        claimed_device_id: claimed_dev.to_owned(),
                                        reason: reason.clone(),
                                        recorded_at_ms: ts,
                                    };
                                tx.put_account_meta(
                                    &catbird_mls::client::channel_scaling::channel_d1_quarantine_key(
                                        cid, entry_seq,
                                    ),
                                    &serde_json::to_string(&rec)?,
                                    ts,
                                )?;
                                let mut d1_state: catbird_mls::client::channel_scaling::ChannelD1VerificationState = tx
                                    .get_account_meta(&d1_key)?
                                    .and_then(|raw| serde_json::from_str(&raw).ok())
                                    .unwrap_or_default();
                                d1_state.upsert_leaf(
                                    claimed_did,
                                    claimed_dev,
                                    &leaf_sig,
                                    catbird_mls::client::channel_scaling::ChannelD1LeafStatus::Failed {
                                        reason: reason.clone(),
                                    },
                                    ts,
                                );
                                tx.put_account_meta(&d1_key, &serde_json::to_string(&d1_state)?, ts)?;
                                c.last_seq = c.last_seq.max(entry_seq);
                                c.updated_at_ms = ts;
                                tx.upsert_conversation(&c)
                            })?;
                            pass.max_seq = pass.max_seq.max(entry_seq);
                            continue;
                        }
                    }
                }
                // `I4` before any effect: the outer signed send binds its sender device key,
                // conversation and message id. A pruned entry keeps only its signed receipt.
                let verified_body = if is_pruned {
                    None
                } else {
                    Some(verify_application_body(
                        signed_req, entry, &peer_map, cid, msg_id,
                    )?)
                };
                let body = verified_body.as_ref().unwrap_or(body);
                // `I13` on every path: the entry's own receipt under the exact method its `kid`
                // names, resolved outside `write_tx` (`I6`).
                let rcpt_val = entry
                    .get("sequencerReceipt")
                    .filter(|v| v.is_object())
                    .ok_or_else(|| {
                        MLSError::Cryptography(format!(
                            "I13: applicationEntry {msg_id} at seq {entry_seq} missing sequencerReceipt"
                        ))
                    })?;
                let expected_rcpt_entry_id = entry
                    .get("entryId")
                    .and_then(|v| v.as_str())
                    .unwrap_or(msg_id);
                if !is_pruned {
                    self.verify_application_prior_or_flag_fork(
                        session_token,
                        cid,
                        entry_seq,
                        expected_rcpt_entry_id,
                        body,
                        rcpt_val,
                        &peer_map,
                        canonical_dev_id,
                        signer,
                    )
                    .await?;
                }
                let rcpt_key = self
                    .receipt_key_for(session_token, &convo.sequencer_did, rcpt_val)
                    .await?;
                let rcpt_sec1 = rcpt_key.as_slice();
                let evidence_key = format!("native.message:{cid}:{msg_id}");
                if db.backend().get_message(msg_id)?.is_some()
                    && db.backend().get_labyrinth_state(&evidence_key)?.is_some()
                {
                    self.finish_received_archive_evidence(
                        cid,
                        msg_id,
                        entry_seq,
                        expected_rcpt_entry_id,
                        rcpt_val,
                        rcpt_sec1,
                    )?;
                    pass.max_seq = pass.max_seq.max(entry_seq);
                    pass.applied = pass.applied.saturating_add(1);
                    continue;
                }
                if is_pruned {
                    // Only the signed receipt remains: it must sequence exactly this entry.
                    db.write_tx(|tx| {
                        let mut c = tx
                            .get_conversation(cid)?
                            .ok_or_else(|| MLSError::group_not_found(cid))?;
                        let pruned = chat_wire::verify_pruned_application_receipt(
                            rcpt_val,
                            rcpt_sec1,
                            &c.sequencer_did,
                            cid,
                            &c.group_id,
                            expected_rcpt_entry_id,
                            entry_seq,
                        )?;
                        if pruned.generation != c.generation {
                            return Err(MLSError::Cryptography(
                                "I13: pruned receipt generation mismatch".into(),
                            ));
                        }
                        if pruned.sender_did != self.account_did
                            || pruned.sender_device_id != canonical_dev_id
                        {
                            record_wasm_peer_send_counter(
                                tx,
                                cid,
                                pruned.generation,
                                pruned.epoch,
                                entry_seq,
                                &pruned.sender_did,
                                &pruned.sender_device_id,
                                None,
                                ts,
                            )?;
                        }
                        c.last_seq = c.last_seq.max(entry_seq);
                        c.updated_at_ms = ts;
                        tx.upsert_conversation(&c)
                    })?;
                    pass.max_seq = pass.max_seq.max(entry_seq);
                    pass.applied = pass.applied.saturating_add(1);
                    continue;
                }
                let peer_counter = {
                    let sender_did = body["actorDid"].as_str().unwrap_or_default();
                    let sender_device_id = body["actorDeviceId"].as_str().unwrap_or_default();
                    if sender_did == self.account_did && sender_device_id == canonical_dev_id {
                        None
                    } else {
                        let send_counter = body["sendCounter"].as_u64().ok_or_else(|| {
                            MLSError::Cryptography("applicationSendBody missing sendCounter".into())
                        })?;
                        let generation = body["prior"]["generation"].as_i64().ok_or_else(|| {
                            MLSError::Cryptography(
                                "applicationSendBody prior missing generation".into(),
                            )
                        })?;
                        let epoch = body["prior"]["epoch"].as_i64().ok_or_else(|| {
                            MLSError::Cryptography("applicationSendBody prior missing epoch".into())
                        })?;
                        let key = chat_wire::peer_send_counter_key(
                            cid,
                            generation,
                            epoch,
                            sender_did,
                            sender_device_id,
                        );
                        let last = db.backend().get_account_meta(&key)?;
                        chat_wire::verify_next_peer_send_counter(last.as_deref(), send_counter)?;
                        Some((
                            generation,
                            epoch,
                            sender_did.to_owned(),
                            sender_device_id.to_owned(),
                            send_counter,
                        ))
                    }
                };

                let app_obj = body
                    .get("applicationMessage")
                    .or_else(|| entry.get("applicationMessage"))
                    .unwrap_or(entry);
                let ct_bytes = chat_wire::json_bytes(
                    app_obj
                        .get("bytes")
                        .or_else(|| entry.get("ciphertext"))
                        .ok_or_else(|| {
                            MLSError::invalid_input("applicationMessageEntry missing bytes")
                        })?,
                )?;
                let journal_key = crate::wasm_client_mutations::pending_send_key(cid, msg_id);
                if let Some(raw) = db.backend().get_account_meta(&journal_key)? {
                    let pending: crate::wasm_client_mutations::PendingApplicationSend =
                        serde_json::from_str(&raw)
                            .map_err(|e| MLSError::Internal(format!("parse send journal: {e}")))?;
                    if pending.archive.sender_did != self.account_did
                        || pending.archive.sender_device_id != canonical_dev_id
                        || STANDARD
                            .decode(&pending.archive.mls_ciphertext_b64)
                            .ok()
                            .as_deref()
                            != Some(ct_bytes.as_slice())
                    {
                        return Err(MLSError::Cryptography(
                            "send journal does not match sequenced application ciphertext".into(),
                        ));
                    }
                    // Own MLS ciphertext is not decryptable. A send whose response was lost is
                    // recovered only from its exact journal; receipt verification, accepted
                    // `sendCounter` advancement and journal retirement share one transaction.
                    self.finish_application_send(
                        pending,
                        rcpt_val,
                        expected_rcpt_entry_id,
                        rcpt_sec1,
                        Some(entry_seq),
                        None,
                    )?;
                    pass.max_seq = pass.max_seq.max(entry_seq);
                    pass.applied = pass.applied.saturating_add(1);
                    continue;
                }

                // Set only when OpenMLS can never open this current-epoch entry for this device.
                let entry_input = ApplicationEntryInput {
                    entry_seq,
                    msg_id,
                    expected_rcpt_entry_id,
                    verified_body: body,
                    rcpt_val,
                    rcpt_key: rcpt_sec1,
                    ct_bytes: ct_bytes.as_slice(),
                    peer_counter: peer_counter.as_ref(),
                    ts,
                };
                let mut undecryptable = None;
                let decrypt_result = db.write_tx(|tx| {
                    let mut c = tx
                        .get_conversation(cid)?
                        .ok_or_else(|| MLSError::group_not_found(cid))?;
                    let group_id_hex = hex::encode(&c.group_id);
                    let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
                    // No group, no roster to authenticate against: never store, advance or ACK.
                    let mut group =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                            .ok_or_else(|| MLSError::group_not_found(cid))?;
                    let mut lookup = ApplicationVerificationLookup {
                        cid,
                        account_did: &self.account_did,
                        peer_map: &peer_map,
                        group_id_hex: &group_id_hex,
                        expected_member_dids: None,
                        verified_leaves: None,
                    };
                    if let Err((err, perm)) = verify_and_persist_application_entry(
                        tx,
                        &provider,
                        &mut group,
                        &mut c,
                        &entry_input,
                        &mut lookup,
                    ) {
                        undecryptable = perm;
                        return Err(err);
                    }
                    tx.upsert_conversation(&c)
                });
                if let (Err(error), Some((reason, epoch))) = (&decrypt_result, undecryptable) {
                    // Never fail-stop or force a rejoin here: later entries, Commits above all,
                    // must still apply. The failed attempt rolled back; record the gap instead,
                    // once the entry proves itself without its plaintext.
                    self.record_undecryptable_application_gap(
                        cid,
                        &entry_input,
                        reason,
                        epoch,
                        error,
                        &peer_map,
                    )?;
                    pass.max_seq = pass.max_seq.max(entry_seq);
                    pass.applied = pass.applied.saturating_add(1);
                    continue;
                }
                decrypt_result?;
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }

            // Every other entry is a signed control entry: its kind comes from its signed body
            // (a relabelled entry is refused), and it verifies under that kind's authority
            // before any effect. An opening (`directRequestEntry`) past the cursor, consumed only
            // by the checked `C33` import, and anything else unrecognised stop the pass here.
            let kind = chat_wire::signed_entry_kind(entry)?;
            if matches!(
                kind,
                SignedMutationKind::CommitTransition
                    | SignedMutationKind::LeafRecoveryFulfillment
                    | SignedMutationKind::LeaveCommitFulfillment
                    | SignedMutationKind::BatchMembershipFulfillment
            ) {
                pass.was_kicked |= self
                    .apply_synced_commit(
                        session_token,
                        cid,
                        entry,
                        kind,
                        &peer_map,
                        canonical_dev_id,
                        signer,
                    )
                    .await?;
                self.evict_epoch_roster_cache(&convo.group_id);
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }
            if matches!(
                kind,
                SignedMutationKind::InviteLinkCreate | SignedMutationKind::InviteLinkRevoke
            ) {
                let actor_did = signed_req
                    .pointer("/body/actorDid")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let actor_dev = signed_req
                    .pointer("/body/actorDeviceId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let key = self.control_signer_key(
                    cid,
                    Some(actor_did),
                    Some(actor_dev),
                    &peer_map,
                    canonical_dev_id,
                    signer,
                )?;
                let (verified, request_digest) =
                    chat_wire::verify_signed_mutation_body_and_digest(signed_req, kind, &key)?;
                if verified["conversationId"].as_str() != Some(cid) {
                    return Err(MLSError::Cryptography(
                        "invite link entry conversationId mismatch".into(),
                    ));
                }
                self.verify_control_entry_receipt(
                    session_token,
                    &convo.sequencer_did,
                    cid,
                    entry,
                    &verified,
                    &request_digest,
                )
                .await?;
                let next = chat_wire::verify_state_version_step(&verified, cid)?;
                let next_str = serde_json::to_string(&next)?;
                db.write_tx(|tx| {
                    let Some(mut c) = tx.get_conversation(cid)? else {
                        return Ok(());
                    };
                    if invite_sync_entry_steps(
                        tx,
                        &c,
                        entry_seq,
                        &verified["prior"],
                        &next,
                        actor_did,
                        actor_did == self.account_did && actor_dev == canonical_dev_id,
                    )? {
                        let mut table = stored_invite_links(tx, cid)?;
                        match kind {
                            SignedMutationKind::InviteLinkCreate => {
                                let link = VerifiedActiveInviteLink::from_create_body(
                                    &verified,
                                    entry_seq.max(0) as u64,
                                )?;
                                let link_id = link.invite_link_id.clone();
                                let replace_id =
                                    verified.get("replaceInviteLinkId").and_then(Value::as_str);
                                let created_ts = invite_link::invite_entry_received_at(entry)?;
                                table.apply_link_created_at(link, replace_id, Some(created_ts))?;
                                if let Some(old_id) = replace_id {
                                    forget_local_invite_secret(tx, old_id, ts)?;
                                }
                                if actor_did == self.account_did
                                    && actor_dev == canonical_dev_id
                                    && tx
                                        .get_account_meta(
                                            &invite_link::local_invite_link_secret_key(&link_id),
                                        )?
                                        .is_some()
                                {
                                    queue_invite_secret_upload(tx, &link_id, ts)?;
                                    clear_staged_invite_create(tx, cid, &link_id)?;
                                }
                            }
                            SignedMutationKind::InviteLinkRevoke => {
                                let link_id =
                                    verified["inviteLinkId"].as_str().ok_or_else(|| {
                                        MLSError::Cryptography(
                                            "inviteLinkRevokeBody missing inviteLinkId".into(),
                                        )
                                    })?;
                                table.apply_link_revoked(link_id);
                                forget_local_invite_secret(tx, link_id, ts)?;
                            }
                            _ => unreachable!(),
                        }
                        store_invite_links(tx, cid, &table, ts)?;
                        tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, ts)?;
                    }
                    c.last_seq = c.last_seq.max(entry_seq);
                    c.updated_at_ms = ts;
                    tx.upsert_conversation(&c)
                })?;
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }
            if kind == SignedMutationKind::InviteLinkRedemption {
                let actor_did = signed_req
                    .pointer("/body/actorDid")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let actor_dev = signed_req
                    .pointer("/body/actorDeviceId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let key = self
                    .pds_device_key(session_token, &mut peer_map, actor_did, actor_dev)
                    .await?;
                let (verified, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
                    signed_req,
                    SignedMutationKind::InviteLinkRedemption,
                    &key,
                )?;
                self.verify_control_entry_receipt(
                    session_token,
                    &convo.sequencer_did,
                    cid,
                    entry,
                    &verified,
                    &request_digest,
                )
                .await?;
                let entry_next = chat_wire::canonicalize_wire_coordinate(
                    entry.get("next").ok_or_else(|| {
                        MLSError::Cryptography(
                            "inviteLinkRedemptionEntry missing next coordinates".into(),
                        )
                    })?,
                    Some(cid),
                )?;
                let local_coords = self.local_coordinates(cid)?;
                let is_own = actor_did == self.account_did && actor_dev == canonical_dev_id;
                let steps = match local_coords.as_ref() {
                    Some(local) => {
                        let already_at_or_past = is_own
                            && (*local == entry_next
                                || (local["generation"] == entry_next["generation"]
                                    && local["stateVersion"].as_i64().is_some_and(|lsv| {
                                        entry_next["stateVersion"]
                                            .as_i64()
                                            .is_some_and(|nsv| nsv <= lsv)
                                    })));
                        if already_at_or_past {
                            false
                        } else {
                            chat_wire::verify_coordinate_step(local, &entry_next, cid, "active")?;
                            true
                        }
                    }
                    None => true,
                };
                let received_at = invite_link::invite_entry_received_at(entry)?;
                let next_gen = entry_next["generation"].as_i64().ok_or_else(|| {
                    MLSError::Cryptography(
                        "inviteLinkRedemptionEntry missing next.generation".into(),
                    )
                })?;
                let next_str = serde_json::to_string(&entry_next)?;
                let recovery = entry.get("recovery").ok_or_else(|| {
                    MLSError::Cryptography("inviteLinkRedemptionEntry missing recovery".into())
                })?;
                let invite_link_id = verified["inviteLinkId"].as_str().ok_or_else(|| {
                    MLSError::Cryptography("inviteLinkRedemptionBody missing inviteLinkId".into())
                })?;
                db.write_tx(|tx| {
                    let Some(mut c) = tx.get_conversation(cid)? else {
                        return Ok(());
                    };
                    if steps {
                        let mut table = stored_invite_links(tx, cid)?;
                        let link = table.active.get(invite_link_id).ok_or_else(|| {
                            MLSError::Cryptography(format!(
                                "O8: invite link {invite_link_id} is not active in local verified state"
                            ))
                        })?;
                        let kp_ref = invite_link::verify_redemption_proof_against_link(
                            cid,
                            &convo.sequencer_did,
                            &verified,
                            link,
                        )?;
                        let already_pending = stored_roster(tx, cid)?
                            .as_ref()
                            .and_then(|r| r.get(actor_did))
                            .is_some_and(|row| row["status"] == "pending");
                        let expected_mode = if already_pending {
                            None
                        } else {
                            Some(InviteLinkMode::Open)
                        };
                        let auth = invite_link::verified_join_add_from_entry(
                            cid,
                            &verified,
                            recovery,
                            kp_ref,
                            next_gen,
                            None,
                            entry_seq.max(0) as u64,
                        )?;
                        table.apply_verified_redemption(
                            invite_link_id,
                            expected_mode,
                            actor_did,
                            received_at,
                            Some(auth),
                        )?;
                        store_invite_links(tx, cid, &table, ts)?;
                        tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, ts)?;
                        apply_verified_invite_admission(tx, cid, actor_did, entry_seq, ts)?;
                    }
                    c.last_seq = c.last_seq.max(entry_seq);
                    c.updated_at_ms = ts;
                    tx.upsert_conversation(&c)
                })?;
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }
            if kind == SignedMutationKind::JoinRequestApprove {
                let actor_did = signed_req
                    .pointer("/body/actorDid")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let actor_dev = signed_req
                    .pointer("/body/actorDeviceId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let admin_key = self.control_signer_key(
                    cid,
                    Some(actor_did),
                    Some(actor_dev),
                    &peer_map,
                    canonical_dev_id,
                    signer,
                )?;
                let (verified_approve, approve_digest) =
                    chat_wire::verify_signed_mutation_body_and_digest(
                        signed_req,
                        SignedMutationKind::JoinRequestApprove,
                        &admin_key,
                    )?;
                if verified_approve["conversationId"].as_str() != Some(cid)
                    || verified_approve["decision"].as_str() != Some("approve")
                {
                    return Err(MLSError::Cryptography(
                        "joinRequestApprovedEntry conversationId or decision mismatch".into(),
                    ));
                }
                self.verify_control_entry_receipt(
                    session_token,
                    &convo.sequencer_did,
                    cid,
                    entry,
                    &verified_approve,
                    &approve_digest,
                )
                .await?;
                let next = chat_wire::verify_state_version_step(&verified_approve, cid)?;
                let redemption_req = entry.get("redemptionRequest").ok_or_else(|| {
                    MLSError::Cryptography(
                        "O8: joinRequestApprovedEntry missing embedded redemptionRequest".into(),
                    )
                })?;
                let req_did = redemption_req
                    .pointer("/body/actorDid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MLSError::Cryptography(
                            "O8: joinRequestApprovedEntry redemptionRequest missing actorDid"
                                .into(),
                        )
                    })?;
                let req_dev = redemption_req
                    .pointer("/body/actorDeviceId")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        MLSError::Cryptography(
                            "O8: joinRequestApprovedEntry redemptionRequest missing actorDeviceId"
                                .into(),
                        )
                    })?;
                let req_key = self
                    .pds_device_key(session_token, &mut peer_map, req_did, req_dev)
                    .await?;
                let (verified_redemption, redemption_digest) =
                    chat_wire::verify_signed_mutation_body_and_digest(
                        redemption_req,
                        SignedMutationKind::InviteLinkRedemption,
                        &req_key,
                    )?;
                let committed_digest = chat_wire::json_bytes(
                    verified_approve.get("joinRequestDigest").ok_or_else(|| {
                        MLSError::Cryptography(
                            "joinRequestApproveBody missing joinRequestDigest".into(),
                        )
                    })?,
                )?;
                if committed_digest.as_slice() != redemption_digest {
                    return Err(MLSError::Cryptography(
                        "O8: joinRequestApprovedEntry joinRequestDigest mismatch".into(),
                    ));
                }
                let received_at = invite_link::invite_entry_received_at(entry)?;
                let next_gen = next["generation"].as_i64().ok_or_else(|| {
                    MLSError::Cryptography(
                        "joinRequestApprovedEntry missing next.generation".into(),
                    )
                })?;
                let join_request_id =
                    verified_approve["joinRequestId"].as_str().ok_or_else(|| {
                        MLSError::Cryptography(
                            "joinRequestApproveBody missing joinRequestId".into(),
                        )
                    })?;
                let invite_link_id =
                    verified_redemption["inviteLinkId"]
                        .as_str()
                        .ok_or_else(|| {
                            MLSError::Cryptography("redemptionRequest missing inviteLinkId".into())
                        })?;
                let recovery_opt = entry.get("recovery").filter(|v| !v.is_null());
                let next_str = serde_json::to_string(&next)?;
                db.write_tx(|tx| {
                    let Some(mut c) = tx.get_conversation(cid)? else {
                        return Ok(());
                    };
                    if invite_sync_entry_steps(
                        tx,
                        &c,
                        entry_seq,
                        &verified_approve["prior"],
                        &next,
                        actor_did,
                        actor_did == self.account_did && actor_dev == canonical_dev_id,
                    )? {
                        let mut table = stored_invite_links(tx, cid)?;
                        let link = table.active.get(invite_link_id).ok_or_else(|| {
                            MLSError::Cryptography(format!(
                                "O8: invite link {invite_link_id} is not active in local verified state"
                            ))
                        })?;
                        let kp_ref = invite_link::verify_redemption_proof_against_link(
                            cid,
                            &convo.sequencer_did,
                            &verified_redemption,
                            link,
                        )?;
                        let already_pending = stored_roster(tx, cid)?
                            .as_ref()
                            .and_then(|r| r.get(req_did))
                            .is_some_and(|row| row["status"] == "pending");
                        let expected_mode = if already_pending {
                            None
                        } else {
                            Some(InviteLinkMode::ApprovalRequired)
                        };
                        let auth = recovery_opt
                            .map(|recovery| {
                                invite_link::verified_join_add_from_entry(
                                    cid,
                                    &verified_redemption,
                                    recovery,
                                    kp_ref,
                                    next_gen,
                                    Some(join_request_id),
                                    entry_seq.max(0) as u64,
                                )
                            })
                            .transpose()?;
                        table.apply_verified_redemption(
                            invite_link_id,
                            expected_mode,
                            req_did,
                            received_at,
                            auth,
                        )?;
                        store_invite_links(tx, cid, &table, ts)?;
                        tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, ts)?;
                        apply_verified_invite_admission(tx, cid, req_did, entry_seq, ts)?;
                    }
                    c.last_seq = c.last_seq.max(entry_seq);
                    c.updated_at_ms = ts;
                    tx.upsert_conversation(&c)
                })?;
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                continue;
            }
            let (verified, next, invitation_seq) = self
                .verify_control_entry(&sync_pass, kind, entry, &mut peer_map)
                .await?;
            let local = self.local_coordinates(cid)?;
            if let (SignedMutationKind::ConversationClose, Some(retired)) = (kind, &next) {
                // A close retires this device's current coordinate, never one it already left.
                chat_wire::steps_from_local(
                    &verified["prior"],
                    retired,
                    local.as_ref(),
                    false,
                    cid,
                )?;
                self.apply_terminal_close(cid, Some(retired), Some(entry_seq))?;
                pass.was_closed = true;
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                break;
            }
            if kind == SignedMutationKind::ResetActivation {
                self.pds_device_key_cache.borrow_mut().clear();
                self.apply_reset_activation(cid, &verified, entry_seq, canonical_dev_id)?;
                pass.was_retired = true;
                pass.max_seq = pass.max_seq.max(entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                break;
            }
            // A `next` steps `stateVersion` from this device's current coordinate
            // (`chat_wire::steps_from_local`; an own transition its answer already recorded moves
            // only the cursor): the verified `next`, its participant effects on the verified roster
            // ([`apply_verified_roster_effects`]) and a metadata transition's verified snapshot
            // are all that is written. With a verified roster, a policy applies only under an
            // active admin by it (`chat_wire::require_active_admin`; mls-ds sequences no other),
            // so no member raises its own role. An acceptance or a removal ends its DID's pending
            // invitation at this seq (`chat_wire::invitation_closed_key`): an invitation is
            // accepted once, and never after its invitee's removal, so an acceptance of an
            // invitation ended before is refused. An acceptance whose invitation this device
            // verified grants the leaf-recovery authorization of its add request
            // ([`Self::fulfill_leaf_recovery`]); one whose invitation predates this device's
            // history grants nothing.
            let actor = verified["actorDid"].as_str().unwrap_or_default();
            let steps = match &next {
                Some(next) => chat_wire::steps_from_local(
                    &verified["prior"],
                    next,
                    local.as_ref(),
                    actor == self.account_did && verified["actorDeviceId"] == canonical_dev_id,
                    cid,
                )?,
                None => false,
            };
            if (kind == SignedMutationKind::PolicyTransition
                || kind == SignedMutationKind::SetWorkspaceBinding)
                && steps
            {
                let roster = stored_roster(db.backend(), cid)?;
                chat_wire::require_active_admin(roster.as_ref(), actor, cid)?;
            }
            let is_acceptance = kind == SignedMutationKind::ParticipantAcceptance;
            let authorization = match invitation_seq.filter(|_| is_acceptance) {
                Some(invitation_seq) => {
                    let closed = db
                        .backend()
                        .get_account_meta(&chat_wire::invitation_closed_key(cid, actor))?;
                    if closed
                        .and_then(|seq| seq.parse::<i64>().ok())
                        .is_some_and(|closed| closed >= invitation_seq)
                    {
                        return Err(MLSError::Cryptography(
                            "invitation chain: the invitation is no longer pending".into(),
                        ));
                    }
                    Some(chat_wire::leaf_recovery_authorization(&verified, cid)?.to_string())
                }
                None => None,
            };
            let mut invitations_closed = chat_wire::removed_participants(kind, &verified);
            if !invitations_closed.is_empty() {
                let mut cache = self.pds_device_key_cache.borrow_mut();
                for did in &invitations_closed {
                    cache.remove(did);
                }
            }
            if is_acceptance {
                invitations_closed.push(actor.to_owned());
            }
            let verified_leave_record = if kind == SignedMutationKind::LeaveRequest {
                let leave_req_id = verified["leaveRequestId"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MLSError::Cryptography("LeaveRequest missing leaveRequestId".into())
                    })?;
                let canon_prior =
                    chat_wire::canonicalize_wire_coordinate(&verified["prior"], Some(cid))?;
                Some((
                    crate::security_policy::verified_leave_request_key(cid, leave_req_id),
                    crate::security_policy::VerifiedLeaveRequestRecord {
                        conversation_id: cid.to_owned(),
                        leave_request_id: leave_req_id.to_owned(),
                        requester_did: actor.to_owned(),
                        prior: canon_prior,
                        seq: entry_seq,
                        cancelled: false,
                    },
                ))
            } else {
                None
            };
            let cancel_leave_key = if kind == SignedMutationKind::LeaveCancellation {
                let leave_req_id = verified["leaveRequestId"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        MLSError::Cryptography("LeaveCancellation missing leaveRequestId".into())
                    })?;
                Some(crate::security_policy::verified_leave_request_key(
                    cid,
                    leave_req_id,
                ))
            } else {
                None
            };
            db.write_tx(|tx| {
                let mut c = tx
                    .get_conversation(cid)?
                    .ok_or_else(|| MLSError::group_not_found(cid))?;
                if let Some((ref key, ref record)) = verified_leave_record {
                    tx.put_account_meta(key, &serde_json::to_string(record)?, ts)?;
                }
                if let Some(ref key) = cancel_leave_key {
                    if let Some(raw) = tx.get_account_meta(key)? {
                        let mut record: crate::security_policy::VerifiedLeaveRequestRecord =
                            serde_json::from_str(&raw)?;
                        if record.requester_did != actor || entry_seq <= record.seq {
                            return Err(MLSError::Cryptography(
                                "LeaveCancellation does not match requester or sequence of LeaveRequest"
                                    .into(),
                            ));
                        }
                        record.cancelled = true;
                        tx.put_account_meta(key, &serde_json::to_string(&record)?, ts)?;
                    }
                }
                if kind == SignedMutationKind::SetWorkspaceBinding && steps {
                    let wb: catbird_mls::metadata::WorkspaceBinding = serde_json::from_value(
                        verified["workspaceBinding"].clone(),
                    )
                    .map_err(|e| {
                        MLSError::Cryptography(format!(
                            "setWorkspaceBindingEntry invalid workspaceBinding: {e}"
                        ))
                    })?;
                    let prior_binding = tx
                        .get_account_meta(
                            &catbird_mls::workspaces::channel_workspace_binding_meta_key(cid),
                        )?
                        .and_then(|raw| {
                            serde_json::from_str::<catbird_mls::metadata::WorkspaceBinding>(&raw)
                                .ok()
                        })
                        .or_else(|| {
                            tx.get_group_metadata(cid)
                                .ok()
                                .flatten()
                                .as_ref()
                                .map(chat_wire::group_metadata_v1_from_row)
                                .and_then(|m| m.workspace_binding)
                        });
                    catbird_mls::metadata::validate_workspace_binding_transition(
                        prior_binding.as_ref(),
                        Some(&wb),
                        "admin",
                    )?;
                    tx.put_account_meta(
                        &catbird_mls::workspaces::channel_workspace_binding_meta_key(cid),
                        &serde_json::to_string(&wb)?,
                        ts,
                    )?;
                    tx.put_account_meta(
                        &catbird_mls::workspaces::channel_od1c_enabled_meta_key(cid),
                        "true",
                        ts,
                    )?;
                    record_post_policy_in_timeline(tx, cid, entry_seq, wb.post_policy, ts)?;
                }
                if kind == SignedMutationKind::MetadataTransition && steps {
                    let snapshot = &verified["metadataSnapshot"];
                    let allow_backup_loosen =
                        crate::security_policy::metadata_transition_may_loosen_history_backup(
                            stored_roster(tx, cid)?.as_ref(),
                            actor,
                        );
                    let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
                    if let Some(mut group) =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    {
                        if let Some((m_epoch, m_ver, meta)) =
                            chat_wire::try_decrypt_group_metadata_snapshot(
                                &mut group, &provider, snapshot,
                            )
                        {
                            let prior_binding = tx
                                .get_group_metadata(cid)?
                                .as_ref()
                                .map(chat_wire::group_metadata_v1_from_row)
                                .and_then(|prior| prior.workspace_binding);
                            let role_at_origin =
                                chat_wire::metadata_snapshot_role_at_origin(snapshot)
                                    .unwrap_or_default();
                            catbird_mls::metadata::validate_workspace_binding_transition(
                                prior_binding.as_ref(),
                                meta.workspace_binding.as_ref(),
                                role_at_origin,
                            )?;
                            let row = chat_wire::group_metadata_row_from_v1(
                                cid, m_ver, m_epoch, &meta, ts,
                            )?;
                            c.title = row.title.clone();
                            wasm_archive_policy::accept_snapshot(
                                tx,
                                cid,
                                entry_seq,
                                &meta,
                                allow_backup_loosen,
                                ts,
                            )?;
                            tx.upsert_group_metadata(&row)?;
                            if let Some(ref binding) = meta.workspace_binding {
                                record_post_policy_in_timeline(
                                    tx,
                                    cid,
                                    entry_seq,
                                    binding.post_policy,
                                    ts,
                                )?;
                            }
                            tx.put_account_meta(
                                &format!("metadata_snapshot_json:{cid}"),
                                &snapshot.to_string(),
                                ts,
                            )?;
                        }
                    }
                }
                if let Some(next) = next.as_ref().filter(|_| steps) {
                    tx.put_account_meta(
                        &format!("conversation_coords:{cid}"),
                        &next.to_string(),
                        ts,
                    )?;
                    apply_verified_roster_effects(tx, cid, kind, &verified, ts)?;
                    if let Some(updated_roster) = stored_roster(tx, cid)? {
                        let is_channel = tx
                            .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                            .is_some_and(|k| k == "channel");
                        if is_channel
                            || tx
                                .get_account_meta(
                                    &catbird_mls::workspaces::channel_role_timeline_key(cid),
                                )?
                                .is_some()
                        {
                            record_roster_roles_in_timeline(
                                tx,
                                cid,
                                entry_seq,
                                &updated_roster,
                                ts,
                            )?;
                        }
                    }
                    let removed_dids = chat_wire::removed_participants(kind, &verified);
                    if kind == SignedMutationKind::PolicyTransition {
                        record_invite_link_removals(tx, cid, &removed_dids, entry_seq, ts)?;
                        record_removed_dids_in_timeline(tx, cid, entry_seq, &removed_dids, ts)?;
                    } else if kind == SignedMutationKind::ZeroLeafLeave {
                        purge_pending_join_adds_for_dids(tx, cid, &removed_dids, ts)?;
                        record_removed_dids_in_timeline(tx, cid, entry_seq, &removed_dids, ts)?;
                    }
                }
                for did in &invitations_closed {
                    tx.put_account_meta(
                        &chat_wire::invitation_closed_key(cid, did),
                        &entry_seq.to_string(),
                        ts,
                    )?;
                }
                if is_acceptance {
                    let key = chat_wire::leaf_recovery_authorization_key(cid);
                    match &authorization {
                        Some(authorization) => tx.put_account_meta(&key, authorization, ts)?,
                        None => tx.delete_account_meta(&key)?,
                    }
                }
                c.last_seq = c.last_seq.max(entry_seq);
                c.updated_at_ms = ts;
                tx.upsert_conversation(&c)
            })?;
            pass.max_seq = pass.max_seq.max(entry_seq);
            pass.applied = pass.applied.saturating_add(1);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls::prelude::tls_codec::Serialize as _;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn inventory_refusal_must_match_method_status_and_code() {
        for (method, status, code, expected) in [
            ("getConversations", 429, "RateLimited", true),
            ("getConversations", 403, "RateLimited", false),
            ("getConversations", 429, "DeviceRevoked", false),
            ("getEntries", 429, "RateLimited", false),
        ] {
            let body = json!({ "error": code });
            let error = MLSError::Internal(format!(
                "GET blue.catbird.chat.{method} returned HTTP {status}: {body}"
            ));
            assert_eq!(inventory_rate_limited(&error), expected);
        }
    }

    #[wasm_bindgen_test]
    fn approval_selects_only_the_target_leaf_recovery() {
        let state = json!({"pendingLeafRecoveryRequests": [
            {"recoveryRequestId": "approved", "requestedAt": "2026-12-02T11:00:00Z"},
            {"recoveryRequestId": "older", "requestedAt": "2026-12-02T10:00:00Z"},
        ]});
        let pending = leaf_recovery_requests(&state, Some("approved"));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0]["recoveryRequestId"], "approved");
        assert!(leaf_recovery_requests(&state, Some("absent")).is_empty());
        let normal_sync = leaf_recovery_requests(&state, None);
        assert_eq!(normal_sync[0]["recoveryRequestId"], "older");
    }

    #[wasm_bindgen_test]
    fn deletion_inventory_pages_bind_the_cursor_to_the_ordered_page() {
        let page = json!({"accountDeletions": [{"seq": 4}, {"seq": 7}], "deletionsCursor": 7});
        let (entries, next) = deletion_inventory_page(&page, 2).unwrap();
        assert_eq!(
            entries.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
            [4, 7]
        );
        assert_eq!(next, Some(7));
        assert!(deletion_inventory_page(&page, 4).is_err());
        let last = json!({"accountDeletions": []});
        assert_eq!(deletion_inventory_page(&last, 7).unwrap().1, None);
        for invalid in [
            json!({"accountDeletions": [{"seq": 4}], "deletionsCursor": 7}),
            json!({"accountDeletions": [{"seq": 7}, {"seq": 4}]}),
            json!({"accountDeletions": [{"seq": 7}, {}]}),
            json!({"accountDeletions": [], "deletionsCursor": 2}),
        ] {
            assert!(deletion_inventory_page(&invalid, 2).is_err());
        }
    }

    #[wasm_bindgen_test]
    fn welcome_uses_captured_time_across_leaf_expiry() {
        use crate::protocol::{clean_leaf_capabilities, CIPHERSUITE};
        use openmls_libcrux_crypto::Provider;
        let suite = CIPHERSUITE;
        let now = now_ms() as u64 / 1000;
        let expiry = now + 3600;
        for operation_secs in [expiry - 1, expiry + 1] {
            let alice = Provider::new().unwrap();
            let bob = Provider::new().unwrap();
            let signer = |provider: &Provider| {
                let pair = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
                pair.store(provider.storage()).unwrap();
                pair
            };
            let credential = |name: &[u8], key: &SignatureKeyPair| CredentialWithKey {
                credential: BasicCredential::new(name.to_vec()).into(),
                signature_key: key.public().into(),
            };
            let alice_key = signer(&alice);
            let bob_key = signer(&bob);
            let config = MlsGroupCreateConfig::builder()
                .ciphersuite(suite)
                .capabilities(clean_leaf_capabilities())
                .lifetime(Lifetime::init(now - 60, now + 86_400))
                .use_ratchet_tree_extension(true)
                .build();
            let mut group = MlsGroup::new(
                &alice,
                &alice_key,
                &config,
                credential(b"alice", &alice_key),
            )
            .unwrap();
            let package = KeyPackage::builder()
                .key_package_lifetime(Lifetime::init(now - 60, expiry))
                .leaf_node_capabilities(clean_leaf_capabilities())
                .build(suite, &bob, &bob_key, credential(b"bob", &bob_key))
                .unwrap();
            let (_, welcome, _) = group
                .add_members(&alice, &alice_key, &[package.key_package().clone()])
                .unwrap();
            let staged = stage_welcome(
                &bob,
                &welcome.tls_serialize_detached().unwrap(),
                operation_secs,
            );
            if operation_secs < expiry {
                staged.unwrap().0.into_group(&bob).unwrap();
            } else {
                assert!(
                    matches!(staged, Err(MLSError::Cryptography(message)) if message.contains("Expired"))
                );
            }
        }
    }

    #[wasm_bindgen_test]
    fn browser_welcome_requires_verified_receipt_inputs() {
        assert!(
            require_browser_welcome_receipt_inputs(&[0; 32], b"receipt", "did:web:ds", b"key")
                .is_err()
        );
        assert!(
            require_browser_welcome_receipt_inputs(&[1; 32], b"", "did:web:ds", b"key").is_err()
        );
        require_browser_welcome_receipt_inputs(&[1; 32], b"receipt", "did:web:ds", b"key").unwrap();
    }

    #[wasm_bindgen_test]
    fn shared_application_verifier_rejects_invalid_aad_receipt_and_attestation() {
        use crate::protocol::{clean_leaf_capabilities, CIPHERSUITE};
        use catbird_mls::messaging::receive::{
            OriginalSenderArchiveAttestationEnvelope, PrivateMessageAadEnvelope,
        };
        use labyrinth_protocol::receipt::{sign_sequencer_receipt, SequencerReceiptPayload};
        use openmls_traits::signatures::Signer as _;
        use p256::ecdsa::SigningKey;

        let suite = CIPHERSUITE;
        let now = now_ms() as u64 / 1000;
        let cid = "00000000-0000-4000-8000-0000000e0001";
        let alice_did = "did:plc:unitveralice";
        let bob_did = "did:plc:unitverbob";
        let alice_dev = "00000000-0000-4000-8000-0000000000a1";
        let bob_dev = "00000000-0000-4000-8000-0000000000b1";
        let sequencer_did = "did:web:ds.unit.test";
        let convo_uuid = uuid::Uuid::parse_str(cid).unwrap();

        let receipt_signing_key = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let receipt_sec1 = receipt_signing_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();

        let make_receipt =
            |msg_id: &str, group_id: &[u8], epoch: u64, seq: u64, commitment: [u8; 32]| -> Value {
                let payload = SequencerReceiptPayload {
                    sequencer_did: sequencer_did.to_string(),
                    conversation_id: cid.to_string(),
                    group_id: group_id.to_vec(),
                    epoch,
                    seq,
                    entry_id: msg_id.to_string(),
                    sender_device_did_url: format!("{bob_did}#{bob_dev}"),
                    archive_commitment: commitment,
                    issued_at_ms: 1_762_516_800_000,
                };
                let signed = sign_sequencer_receipt(
                    &receipt_signing_key,
                    &format!("{sequencer_did}#mls-receipt-1"),
                    &payload,
                )
                .unwrap();
                json!({
                    "sequencerDid": payload.sequencer_did,
                    "conversationId": payload.conversation_id,
                    "generation": 1,
                    "groupId": STANDARD.encode(&payload.group_id),
                    "epoch": payload.epoch,
                    "senderDid": bob_did,
                    "senderDeviceId": bob_dev,
                    "entryId": payload.entry_id,
                    "archiveCommitment": STANDARD.encode(payload.archive_commitment),
                    "seq": payload.seq,
                    "issuedAtMs": payload.issued_at_ms,
                    "kid": signed.key_id,
                    "signature": STANDARD.encode(signed.signature),
                })
            };

        for use_leaf_cache in [true, false] {
            let alice_conn = SqliteConn::open_in_memory(&"01".repeat(32)).unwrap();
            let bob_conn = SqliteConn::open_in_memory(&"02".repeat(32)).unwrap();
            let alice_provider =
                OpenMlsKvProvider::new(OpenMlsKvStorage::new(&alice_conn)).unwrap();
            let bob_provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&bob_conn)).unwrap();

            let alice_key = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
            alice_key.store(alice_provider.storage()).unwrap();
            let bob_key = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
            bob_key.store(bob_provider.storage()).unwrap();

            let cred = |did: &str, dev: &str, key: &SignatureKeyPair| CredentialWithKey {
                credential: BasicCredential::new(format!("{did}#{dev}").into_bytes()).into(),
                signature_key: key.public().into(),
            };
            let config = MlsGroupCreateConfig::builder()
                .ciphersuite(suite)
                .capabilities(clean_leaf_capabilities())
                .lifetime(Lifetime::init(now - 60, now + 86_400))
                .use_ratchet_tree_extension(true)
                .build();
            let mut alice_group = MlsGroup::new_with_group_id(
                &alice_provider,
                &alice_key,
                &config,
                GroupId::from_slice(&[0x55u8; 32]),
                cred(alice_did, alice_dev, &alice_key),
            )
            .unwrap();
            let bob_kp = KeyPackage::builder()
                .key_package_lifetime(Lifetime::init(now - 60, now + 86_400))
                .leaf_node_capabilities(clean_leaf_capabilities())
                .build(
                    suite,
                    &bob_provider,
                    &bob_key,
                    cred(bob_did, bob_dev, &bob_key),
                )
                .unwrap();
            let (_, welcome, _) = alice_group
                .add_members(&alice_provider, &alice_key, &[bob_kp.key_package().clone()])
                .unwrap();
            alice_group.merge_pending_commit(&alice_provider).unwrap();
            let mut bob_group = stage_welcome(
                &bob_provider,
                &welcome.tls_serialize_detached().unwrap(),
                now,
            )
            .unwrap()
            .0
            .into_group(&bob_provider)
            .unwrap();

            let group_id = alice_group.group_id().as_slice().to_vec();
            let group_id_hex = hex::encode(&group_id);
            let expected_members =
                crate::wasm_client_mutations::member_root_dids(&alice_group).unwrap();
            let mut peer_map: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
            peer_map.insert(
                bob_did.to_string(),
                vec![(bob_dev.to_string(), bob_key.public().to_vec())],
            );

            let mut convo = ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group_id.clone(),
                epoch: 1,
                generation: 1,
                last_seq: 1,
                unread_count: 0,
                sequencer_did: sequencer_did.to_string(),
                space_uri: None,
                title: None,
                updated_at_ms: 0,
            };
            alice_conn.upsert_conversation(&convo).unwrap();

            let build_msg = |bob_group: &mut MlsGroup,
                             msg_id: &str,
                             att_dev_id: &str,
                             seq: u64|
             -> (Vec<u8>, Value, Value) {
                let msg_uuid = uuid::Uuid::parse_str(msg_id).unwrap();
                let frame_json =
                    serde_json::to_string(&catbird_mls::MLSMessagePayload::text("hi")).unwrap();
                let frame_nonce = [0x11u8; 32];
                let commitment =
                    PrivateMessageAadEnvelope::for_payload(&frame_nonce, frame_json.as_bytes())
                        .archive_commitment;
                let pk: [u8; 32] = bob_key.public().try_into().unwrap();
                let transcript =
                    labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
                        bob_did,
                        att_dev_id,
                        &pk,
                        cid,
                        msg_id,
                        &commitment,
                    );
                let attestation = OriginalSenderArchiveAttestationEnvelope {
                    sender_did: bob_did.to_string(),
                    sender_device_id: att_dev_id.to_string(),
                    sender_transport_public_key: bob_key.public().to_vec(),
                    signature: bob_key.sign(&transcript).unwrap(),
                };
                let inner = PrivateMessagePlaintextEnvelope {
                    frame_nonce,
                    canonical_payload_bytes: frame_json.as_bytes().to_vec(),
                    original_sender_attestation: Some(attestation.clone()),
                }
                .to_padded_bytes()
                .unwrap();
                let aad_prior = chat_wire::build_aad_prior_coordinate(
                    &convo_uuid,
                    &group_id,
                    1,
                    1,
                    1,
                    &[0u8; 32],
                    &[0u8; 32],
                );
                let aad_val = json!({
                    "protocolVersion": "1",
                    "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                    "generation": 1,
                    "messageId": STANDARD.encode(msg_uuid.as_bytes()),
                    "prior": aad_prior,
                    "archiveCommitment": { "$bytes": STANDARD.encode(commitment) },
                    "originalSenderAttestation": attestation.to_aad_json(),
                });
                let aad_bytes = canonical_application_aad_bytes(&aad_val).unwrap();
                bob_group.set_aad(aad_bytes);
                let ct = bob_group
                    .create_message(&bob_provider, &bob_key, &inner)
                    .unwrap()
                    .tls_serialize_detached()
                    .unwrap();
                bob_group.set_aad(Vec::new());
                let body = json!({
                    "actorDid": bob_did,
                    "actorDeviceId": bob_dev,
                    "aad": aad_val,
                });
                let rcpt = make_receipt(msg_id, &group_id, 1, seq, commitment);
                (ct, body, rcpt)
            };

            let mut leaf_cache = VerifiedLeafMap::new();

            // 1. Invalid AAD rejected identically with and without leaf cache.
            let msg1 = "00000000-0000-4000-8000-000000000011";
            let (ct1, mut body1, rcpt1) = build_msg(&mut bob_group, msg1, bob_dev, 2);
            body1["aad"]["archiveCommitment"] = json!({ "$bytes": STANDARD.encode([0x99u8; 32]) });
            let entry1 = ApplicationEntryInput {
                entry_seq: 2,
                msg_id: msg1,
                expected_rcpt_entry_id: msg1,
                verified_body: &body1,
                rcpt_val: &rcpt1,
                rcpt_key: &receipt_sec1,
                ct_bytes: &ct1,
                peer_counter: None,
                ts: 100,
            };
            let mut lookup1 = ApplicationVerificationLookup {
                cid,
                account_did: alice_did,
                peer_map: &peer_map,
                group_id_hex: &group_id_hex,
                expected_member_dids: use_leaf_cache.then_some(expected_members.as_slice()),
                verified_leaves: use_leaf_cache.then_some(&mut leaf_cache),
            };
            let (err1, perm1) = verify_and_persist_application_entry(
                &alice_conn,
                &alice_provider,
                &mut alice_group,
                &mut convo,
                &entry1,
                &mut lookup1,
            )
            .unwrap_err();
            assert!(perm1.is_none());
            assert!(
                err1.to_string()
                    .contains("decrypted MLS AAD differs from signed outer application AAD"),
                "unexpected error: {err1}"
            );
            assert_eq!(convo.last_seq, 1);

            // 2. Mismatched original-sender attestation rejected identically.
            let msg2 = "00000000-0000-4000-8000-000000000012";
            let (ct2, body2, rcpt2) = build_msg(
                &mut bob_group,
                msg2,
                "00000000-0000-4000-8000-000000000bad",
                2,
            );
            let entry2 = ApplicationEntryInput {
                entry_seq: 2,
                msg_id: msg2,
                expected_rcpt_entry_id: msg2,
                verified_body: &body2,
                rcpt_val: &rcpt2,
                rcpt_key: &receipt_sec1,
                ct_bytes: &ct2,
                peer_counter: None,
                ts: 101,
            };
            let mut lookup2 = ApplicationVerificationLookup {
                cid,
                account_did: alice_did,
                peer_map: &peer_map,
                group_id_hex: &group_id_hex,
                expected_member_dids: use_leaf_cache.then_some(expected_members.as_slice()),
                verified_leaves: use_leaf_cache.then_some(&mut leaf_cache),
            };
            let (err2, perm2) = verify_and_persist_application_entry(
                &alice_conn,
                &alice_provider,
                &mut alice_group,
                &mut convo,
                &entry2,
                &mut lookup2,
            )
            .unwrap_err();
            assert!(perm2.is_none());
            assert!(
                err2.to_string()
                    .contains("original sender attestation differs from decrypted MLS sender leaf"),
                "unexpected error: {err2}"
            );
            assert_eq!(convo.last_seq, 1);

            // 3. Invalid receipt (wrong seq) rejected identically.
            let msg3 = "00000000-0000-4000-8000-000000000013";
            let (ct3, body3, rcpt3) = build_msg(&mut bob_group, msg3, bob_dev, 99);
            let entry3 = ApplicationEntryInput {
                entry_seq: 2,
                msg_id: msg3,
                expected_rcpt_entry_id: msg3,
                verified_body: &body3,
                rcpt_val: &rcpt3,
                rcpt_key: &receipt_sec1,
                ct_bytes: &ct3,
                peer_counter: None,
                ts: 102,
            };
            let mut lookup3 = ApplicationVerificationLookup {
                cid,
                account_did: alice_did,
                peer_map: &peer_map,
                group_id_hex: &group_id_hex,
                expected_member_dids: use_leaf_cache.then_some(expected_members.as_slice()),
                verified_leaves: use_leaf_cache.then_some(&mut leaf_cache),
            };
            let (err3, perm3) = verify_and_persist_application_entry(
                &alice_conn,
                &alice_provider,
                &mut alice_group,
                &mut convo,
                &entry3,
                &mut lookup3,
            )
            .unwrap_err();
            assert!(perm3.is_none());
            assert!(err3.to_string().contains("I13"), "unexpected error: {err3}");
            assert_eq!(convo.last_seq, 1);

            // 4. Valid entry succeeds and updates conversation fields without upserting.
            let msg4 = "00000000-0000-4000-8000-000000000014";
            let (ct4, body4, rcpt4) = build_msg(&mut bob_group, msg4, bob_dev, 2);
            let entry4 = ApplicationEntryInput {
                entry_seq: 2,
                msg_id: msg4,
                expected_rcpt_entry_id: msg4,
                verified_body: &body4,
                rcpt_val: &rcpt4,
                rcpt_key: &receipt_sec1,
                ct_bytes: &ct4,
                peer_counter: None,
                ts: 103,
            };
            let mut lookup4 = ApplicationVerificationLookup {
                cid,
                account_did: alice_did,
                peer_map: &peer_map,
                group_id_hex: &group_id_hex,
                expected_member_dids: use_leaf_cache.then_some(expected_members.as_slice()),
                verified_leaves: use_leaf_cache.then_some(&mut leaf_cache),
            };
            verify_and_persist_application_entry(
                &alice_conn,
                &alice_provider,
                &mut alice_group,
                &mut convo,
                &entry4,
                &mut lookup4,
            )
            .unwrap();
            assert_eq!(convo.last_seq, 2);
            assert_eq!(convo.unread_count, 1);
            assert!(alice_conn.get_message(msg4).unwrap().is_some());
            assert_eq!(
                alice_conn.get_conversation(cid).unwrap().unwrap().last_seq,
                1,
                "caller retains responsibility for tx.upsert_conversation"
            );
            if use_leaf_cache {
                assert_eq!(leaf_cache.len(), 1);
            }
        }
    }

    #[wasm_bindgen_test]
    fn ds_post_json_status_accepts_2xx_and_rejects_non_2xx() {
        for status in [200u16, 201, 204, 299] {
            let body = format!("{{\"ok\":{status}}}").into_bytes();
            let got = check_ds_post_json_status(
                "blue.catbird.chat.test",
                DsResponse {
                    status,
                    retry_after: None,
                    headers: Vec::new(),
                    body: body.clone(),
                },
            )
            .expect("2xx status must succeed");
            assert_eq!(got, body);
        }

        for status in [199u16, 300, 400, 401, 429, 500, 503] {
            let err = check_ds_post_json_status(
                "blue.catbird.chat.test",
                DsResponse {
                    status,
                    retry_after: Some("5".into()),
                    headers: Vec::new(),
                    body: b"refused".to_vec(),
                },
            )
            .unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "Internal error: POST blue.catbird.chat.test returned HTTP {status}: refused"
                )
            );
        }
    }

    #[wasm_bindgen_test]
    fn received_plaintext_json_preserves_structured_reactions_and_keeps_json_text_as_text() {
        let target_id = "00000000-0000-4000-8000-000000000001";
        for action in ["add", "remove"] {
            let (_display, frame_json) =
                crate::wasm_client_mutations::canonical_reaction_frame(target_id, "🐦", action)
                    .expect("canonical reaction frame");
            let (_body, wrapped) = catbird_mls::messaging::receive::parse_canonical_message_body(
                frame_json.as_bytes(),
            )
            .expect("core parser accepts reaction");

            let preserved = received_plaintext_json(&frame_json, wrapped);
            assert_eq!(preserved, frame_json);
            let parsed: Value = serde_json::from_str(&preserved).unwrap();
            assert_eq!(parsed["messageType"], "reaction");
            assert!(parsed.get("text").is_none());
            assert_eq!(parsed["reaction"]["messageId"], target_id);
            assert_eq!(parsed["reaction"]["emoji"], "🐦");
            assert_eq!(parsed["reaction"]["action"], action);
        }

        // Normal text that looks like JSON (sent via canonical_labyrinth_frame_for_text) stays text.
        let reaction_looking = r#"{"version":1,"messageType":"reaction","reaction":{"messageId":"m1","emoji":"🐦","action":"add"}}"#;
        for raw_text in [
            r#"{"foo":"bar"}"#,
            r#"{"messageType":"reaction","reaction":{"messageId":"m1","emoji":"🐦","action":"add"}}"#,
            reaction_looking,
        ] {
            let (_display, text_frame) =
                crate::wasm_client_mutations::canonical_labyrinth_frame_for_text(raw_text);
            let (_body, parsed_json) =
                catbird_mls::messaging::receive::parse_canonical_message_body(
                    text_frame.as_bytes(),
                )
                .expect("text frame parses");
            let preserved = received_plaintext_json(&text_frame, parsed_json.clone());
            assert_eq!(preserved, parsed_json);
            let parsed: Value = serde_json::from_str(&preserved).unwrap();
            assert_eq!(parsed["messageType"], "text");
            assert_eq!(parsed["text"], raw_text);
            assert!(parsed.get("reaction").is_none());
        }

        // The core never turns raw JSON or a malformed typed envelope into visible text.
        for malformed in [
            r#"{"foo":"bar"}"#,
            r#"{"messageType":"reaction","reaction":{"messageId":"m1","emoji":"🐦","action":"add"}}"#,
            r#"{"version":1,"messageType":"reaction","reaction":{"messageId":"   ","emoji":"🐦","action":"add"}}"#,
        ] {
            let (body, parsed_json) =
                catbird_mls::messaging::receive::parse_canonical_message_body(malformed.as_bytes())
                    .expect("raw JSON parses");
            assert!(body.is_empty());
            let preserved = received_plaintext_json(malformed, parsed_json.clone());
            assert_eq!(preserved, parsed_json);
            let parsed: Value = serde_json::from_str(&preserved).unwrap();
            assert!(parsed.get("text").is_none());
        }
    }
}

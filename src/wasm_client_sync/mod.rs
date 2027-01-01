//! Async network, `I4`/`I13`/`I14` verification, `C33` consent, Labyrinth Space archival,
//! and `sync()` catch-up methods for `WasmMlsClient` (`Spec §6.3`, `I6`).

mod account_deletion;
mod commits;
mod control_dispatch;
mod direct_requests;
mod entry_pipeline;
mod pds;
mod recovery;
mod transport;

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

use account_deletion::deletion_inventory_page;
pub(crate) use entry_pipeline::advance_wasm_counter_epoch;
#[cfg(test)]
use entry_pipeline::{
    received_plaintext_json, verify_and_persist_application_entry, ApplicationEntryInput,
    ApplicationVerificationLookup, VerifiedLeafMap,
};
pub(crate) use recovery::AdmissionProofCheck;
use recovery::{build_join_config, require_browser_welcome_receipt_inputs};
#[cfg(test)]
use recovery::{leaf_recovery_requests, stage_welcome};
pub(crate) use transport::{
    check_ds_post_json_status, send_bounded_http, send_bounded_http_typed, BoundedHttpError,
    BoundedHttpOutput, DsResponse,
};

/// Borrowed authenticated sync session credentials shared across sync and C33 helpers.
/// Holds no `RefCell` guards so it may be safely passed across `.await` points.
#[derive(Clone, Copy)]
pub(crate) struct SyncSessionContext<'a> {
    pub session_token: &'a str,
    pub canonical_dev_id: &'a str,
    pub signer: &'a SignatureKeyPair,
    pub auth_gen: i64,
}

pub(crate) const MAX_CONCURRENT_ROOM_TASKS: usize = 6;
pub(crate) const MAX_CONCURRENT_PEER_VERIFICATIONS: usize = 4;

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

/// How many recent `postPolicy` rejections a channel keeps.
const MAX_POST_POLICY_REJECTIONS: usize = 200;

/// Evaluate `postPolicy` against the sender's immutable MLS control-log role at `entry_seq`
/// (`Spec §5.4`).
///
/// Called strictly AFTER MLS decryption + per-sender counter advance + `I13` receipt verification
/// so that an unauthorized live message NEVER wedges `seq` or the sender's ratchet, and is instead
/// deterministically recorded as a policy rejection and excluded from `messages` and archive.
/// Records a `postPolicy` rejection and answers `false` for a message its sender could not post.
/// Only the latest [`MAX_POST_POLICY_REJECTIONS`] are kept, so a member who keeps posting against
/// the policy cannot make the row grow forever.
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
                let excess = records.len().saturating_sub(MAX_POST_POLICY_REJECTIONS);
                records.drain(..excess);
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

/// The workspace binding this device has verified for a channel: the server-registered copy when
/// there is one, with the rolling history window that only the encrypted group metadata carries.
pub(crate) fn stored_workspace_binding(
    backend: &impl WasmSqlBackend,
    cid: &str,
) -> Result<Option<catbird_mls::metadata::WorkspaceBinding>, MLSError> {
    let encrypted = backend
        .get_group_metadata(cid)?
        .as_ref()
        .map(chat_wire::group_metadata_v1_from_row)
        .and_then(|meta| meta.workspace_binding);
    Ok(backend
        .get_account_meta(&catbird_mls::workspaces::channel_workspace_binding_meta_key(cid))?
        .and_then(|raw| serde_json::from_str::<catbird_mls::metadata::WorkspaceBinding>(&raw).ok())
        .map(|registered| registered.with_rolling_days_from(encrypted.as_ref()))
        .or(encrypted))
}

impl WasmMlsClient {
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
        self.sync_tracking_inventory_with_options(inventory_read, true)
            .await
    }

    pub(crate) async fn sync_tracking_inventory_with_options(
        &self,
        inventory_read: &std::cell::Cell<bool>,
        clear_device_key_cache: bool,
    ) -> Result<u32, MLSError> {
        let Some((session_token, canonical_dev_id)) = self.live_session() else {
            return Ok(0);
        };
        if clear_device_key_cache {
            // Explicit sync re-verifies PDS device keys fresh (`acf_314eb14b`).
            self.pds_device_key_cache.borrow_mut().clear();
        }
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
        let session = SyncSessionContext {
            session_token: &session_token,
            canonical_dev_id: &canonical_dev_id,
            signer: &signer,
            auth_gen,
        };
        applied = applied.saturating_add(
            self.sync_pending_welcomes(
                &session,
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
        self.finish_sync_archive(&canonical_dev_id, &mut failures)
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
        self.finish_sync_archive(device, &mut failures).await?;
        Ok((applied, failures))
    }

    /// A previous send or read can leave archive work even on a poll with zero applied entries.
    /// Flush first, then recompute the signed ACK from durable state for every affected joined
    /// room. A partial archive failure can still have made other rooms' batches durable.
    async fn finish_sync_archive(
        &self,
        device: &str,
        failures: &mut Vec<ConversationSyncFailure>,
    ) -> Result<(), MLSError> {
        if !self.is_auto_labyrinth_flush_enabled()? {
            return Ok(());
        }
        let db = self.require_db_mls()?;
        // Snapshot every queued room before the flush can dequeue it. A backlog
        // can span many upload pages, and its payloads are unnecessary here.
        let rooms: BTreeSet<_> = db
            .backend()
            .queued_conversation_ids()?
            .into_iter()
            .collect();
        if rooms.is_empty() {
            if let Err(error) = self.run_archive_upkeep_on_sync().await {
                tracing::warn!(%error, "archive upkeep deferred");
            }
            return Ok(());
        }
        if let Err(error) = self.flush_labyrinth_queue_impl(None).await {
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
                let recovery_session = SyncSessionContext {
                    session_token,
                    canonical_dev_id,
                    signer,
                    auth_gen,
                };
                let (recovered, cached_state_resp) = self
                    .fulfill_leaf_recovery_with_state(
                        &recovery_session,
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
        let inventory_session = SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
        };
        let results: Vec<(String, Result<(u32, Option<(String, Value)>), MLSError>)> =
            stream::iter(targets)
                .map(|(cid, state)| async move {
                    let res = self
                        .sync_inventory_item(&inventory_session, cid, state)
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
    async fn sync_inventory_item(
        &self,
        session: &SyncSessionContext<'_>,
        cid: &str,
        state: &Value,
    ) -> Result<(u32, Option<(String, Value)>), MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            ..
        } = *session;
        let _guard = self.room_sync.acquire(cid).await;
        let coords = state.get("coordinates").unwrap_or(&Value::Null);
        let db = self.require_db_mls()?;
        let has_local = db.backend().get_conversation(cid)?.is_some();
        let listed_kind = state
            .get("conversationKind")
            .or_else(|| state.get("kind"))
            .and_then(Value::as_str)
            .filter(|kind| !kind.is_empty());
        // The inventory is unsigned: it names a kind this device has not recorded, and never
        // changes one it has. An item without a kind records nothing.
        let kind_key = crate::security_policy::conversation_kind_key(cid);
        let recorded_kind = db
            .backend()
            .get_account_meta(&kind_key)?
            .filter(|kind| !kind.is_empty());
        let kind = match (recorded_kind.as_deref(), listed_kind) {
            (Some(recorded), listed) => {
                if listed.is_some_and(|listed| listed != recorded) {
                    tracing::warn!(
                        conversation_id = cid,
                        recorded,
                        listed,
                        "ignoring a different conversationKind from the inventory"
                    );
                }
                recorded
            }
            (None, Some(listed)) => {
                if has_local && matches!(listed, "group" | "channel") {
                    db.write_tx(|tx| tx.put_account_meta(&kind_key, listed, now_ms()))?;
                }
                listed
            }
            (None, None) => "group",
        };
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
            let me = state["participants"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|p| p["userDid"].as_str() == Some(self.account_did.as_str()));
            match me.map(|me| (&me["status"], me.get("invitationProvenance"))) {
                Some((status, Some(provenance))) if status == "pending" => {
                    if let Err(error) = self
                        .accept_group_invitation(
                            session,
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
    async fn accept_group_invitation(
        &self,
        session: &SyncSessionContext<'_>,
        cid: &str,
        state_sequencer_did: Option<&str>,
        coords: &Value,
        invitation_provenance: &Value,
    ) -> Result<(), MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
        } = *session;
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
            let kind_key = crate::security_policy::conversation_kind_key(cid);
            if tx.get_account_meta(&kind_key)?.as_deref() != Some("channel") {
                tx.put_account_meta(&kind_key, "group", ts)?;
            }
            store_roster(tx, cid, roster, ts)?;
            clear_invite_links(tx, cid)?;
            tx.delete_account_meta(&chat_wire::leaf_recovery_authorization_key(cid))
        })?;
        if let Some(gid) = retired_group_id {
            self.evict_epoch_roster_cache(&gid);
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
    fn sync_room_snapshot_keeps_empty_ids_without_changing_uploads() {
        use catbird_mls::storage::LabyrinthQueueRow;

        let conn = SqliteConn::open_in_memory(&"01".repeat(32)).unwrap();
        assert!(conn.queued_conversation_ids().unwrap().is_empty());
        for (index, cid) in ["", "z", "a", "", "a"].into_iter().enumerate() {
            conn.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: format!("item-{index}"),
                conversation_id: cid.into(),
                group_id_hex: "00".into(),
                seq: index as i64,
                payload_bytes: vec![index as u8],
                created_at_ms: index as i64,
            })
            .unwrap();
            if index == 0 {
                assert_eq!(conn.queued_conversation_ids().unwrap(), [""]);
                assert!(conn
                    .list_labyrinth_queue_conversations()
                    .unwrap()
                    .is_empty());
            }
        }
        let before = conn.list_labyrinth_queue(None, usize::MAX).unwrap();
        let expected: BTreeSet<_> = before
            .iter()
            .map(|row| row.conversation_id.clone())
            .collect();
        for _ in 0..2 {
            let ids = conn.queued_conversation_ids().unwrap();
            assert_eq!(ids, ["", "a", "z"]);
            assert_eq!(ids.into_iter().collect::<BTreeSet<_>>(), expected);
            assert_eq!(
                conn.list_labyrinth_queue_conversations().unwrap(),
                ["a", "z"]
            );
        }
        assert_eq!(conn.list_labyrinth_queue(None, usize::MAX).unwrap(), before);
    }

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

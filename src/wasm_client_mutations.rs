//! Async `mls-ds` `/xrpc/blue.catbird.chat.*` mutations for `WasmMlsClient` (`Spec §6.3`, `I4`, `I6`, `I13`, `C33`).
//!
//! Every network call executes strictly outside `WasmAccountDb::write_tx` (`I6`).

use std::collections::BTreeSet;
use std::rc::Rc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::stream::{self, StreamExt};
use openmls::prelude::tls_codec::Serialize as TlsSerialize;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer as _;
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use catbird_mls::canonical_transport::{
    canonical_application_aad_bytes, canonical_commit_aad_bytes, derive_key_id,
    is_transient_wire_failure, CanonicalOperation,
};
use catbird_mls::chat_v2::ids::BareDid;
use catbird_mls::chat_v2::transcript::direct_request as dr_transcript;
use catbird_mls::chat_v2::transcript::SignedMutationKind;
use catbird_mls::client::chat_wire;
use catbird_mls::client::{
    normalize_account_did, LeaveConversationOutcome, QueuedLabyrinthArchivePayload,
    UploadedConversationAttachment,
};
use catbird_mls::direct_request_keys::{
    DirectRequestKeyPublication, DirectRequestKeyPublicationInput,
};
use catbird_mls::direct_request_shared_crypto::build_request_key_publication_with_partridge_ext;
use catbird_mls::groups::metadata_v1::validate_metadata_snapshot_size;
use catbird_mls::messaging::receive::{
    OriginalSenderArchiveAttestationEnvelope, PrivateMessageAadEnvelope,
    PrivateMessagePlaintextEnvelope,
};
use catbird_mls::metadata::{
    derive_metadata_key_from_group, encrypt_metadata_snapshot_with_nonce, GroupMetadataV1,
};
use catbird_mls::payload_types::{
    MLSAudioEmbed, MLSEmbedData, MLSImageEmbed, MLSMessagePayload, ReactionAction,
};
use catbird_mls::storage::driver_wasm::WasmSqlBackend;
use catbird_mls::storage::{
    ConversationRow, GroupMetadataRow, KvWriteBatch, KvWriteOverlay, MessageRow, OpenMlsKvProvider,
    OpenMlsKvStorage,
};
use catbird_mls::{ConversationSyncFailure, MLSError};

use crate::wasm_archive_policy;
use crate::wasm_client_group_creation::{pending_group_creation_error, GROUP_CREATION_RESIGNED};
use crate::wasm_client_sync::{
    apply_verified_roster_effects, consume_verified_join_add, purge_pending_join_adds_for_dids,
    record_invite_link_removals, refusal_code, store_roster, stored_local_coordinates,
    stored_roster, MAX_CONCURRENT_ROOM_TASKS,
};

use crate::protocol::{CIPHERSUITE, CIPHERSUITE_NAME};
use crate::wasm_client::{now_ms, now_secs, WasmMlsClient};
use crate::wasm_util::{random_array, require_uuid_v4 as uuid_v4, sleep_ms};

pub(crate) fn canonical_labyrinth_frame_for_text(input: &str) -> (String, String) {
    if let Ok(value) = serde_json::from_str::<Value>(input) {
        if value.get("text").and_then(Value::as_str).is_some() {
            let mut frame: Value =
                serde_json::from_str(&chat_wire::canonical_labyrinth_frame_json(input))
                    .unwrap_or_else(|_| value.clone());
            // A simple `{text, noBackup}` display object is upgraded to a typed MLS frame by
            // chat_wire. Carry its explicit sender veto across that normalization.
            if let (Some(no_backup), Some(object)) = (value.get("noBackup"), frame.as_object_mut())
            {
                object.insert("noBackup".into(), no_backup.clone());
            }
            return (input.to_string(), frame.to_string());
        }
    }
    let display = json!({ "text": input }).to_string();
    let frame_out = chat_wire::canonical_labyrinth_frame_json(&display);
    (display, frame_out)
}

/// Parameters for sending a media (image or audio) attachment message.
pub(crate) struct MediaAttachmentRequest<'a> {
    pub conversation_id: &'a str,
    pub message_id: &'a str,
    pub text: &'a str,
    pub uploaded: &'a UploadedConversationAttachment,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub alt_text: Option<String>,
    pub duration_ms: Option<u64>,
    pub waveform: Option<Vec<f32>>,
    pub transcript: Option<String>,
    pub reply: Option<Value>,
}

/// Parameters for creating a live MLS group conversation.
struct GroupCreationRequest<'a> {
    session_token: &'a str,
    canonical_convo_id: &'a str,
    convo_uuid: &'a uuid::Uuid,
    sequencer_did: &'a str,
    canonical_dev_id: &'a str,
    peers: &'a [String],
    title: Option<String>,
    description: Option<String>,
    conversation_kind: &'a str,
    workspace_binding: Option<catbird_mls::metadata::WorkspaceBinding>,
}

/// Encrypted `account_meta` journal and global operation-id index for exact creation replay.
pub(crate) fn group_creation_key(operation_id: &str) -> String {
    format!("group_creation:{operation_id}")
}

const GROUP_CREATIONS_KEY: &str = "group_creations";

fn group_creation_operation_ids(tx: &impl WasmSqlBackend) -> Result<Vec<String>, MLSError> {
    tx.get_account_meta(GROUP_CREATIONS_KEY)?
        .map(|raw| serde_json::from_str(&raw))
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(|e| MLSError::Internal(format!("parse group creation journal index: {e}")))
}

fn group_creation_for_conversation(
    tx: &impl WasmSqlBackend,
    conversation_id: &str,
) -> Result<Option<(String, String)>, MLSError> {
    let mut found = None;
    for operation_id in group_creation_operation_ids(tx)? {
        let Some(raw) = tx.get_account_meta(&group_creation_key(&operation_id))? else {
            continue;
        };
        let pending: chat_wire::PendingGroupCreation = serde_json::from_str(&raw)
            .map_err(|e| MLSError::Internal(format!("parse group creation journal: {e}")))?;
        if pending.conversation_id == conversation_id {
            if found.is_some() {
                return Err(MLSError::InvalidState(
                    "multiple pending creations for one conversation".into(),
                ));
            }
            found = Some((operation_id, raw));
        }
    }
    Ok(found)
}

fn put_group_creation(
    tx: &impl WasmSqlBackend,
    pending: &chat_wire::PendingGroupCreation,
) -> Result<bool, MLSError> {
    if group_creation_for_conversation(tx, &pending.conversation_id)?.is_some() {
        return Ok(false);
    }
    let key = group_creation_key(&pending.journal_id);
    if tx.get_account_meta(&key)?.is_some() {
        return Err(MLSError::InvalidState(
            "group creation operation id already exists".into(),
        ));
    }
    tx.put_account_meta(
        &key,
        &serde_json::to_string(pending)?,
        pending.created_at_ms,
    )?;
    let mut operation_ids = group_creation_operation_ids(tx)?;
    operation_ids.push(pending.journal_id.clone());
    operation_ids.sort();
    tx.put_account_meta(
        GROUP_CREATIONS_KEY,
        &serde_json::to_string(&operation_ids)?,
        pending.created_at_ms,
    )?;
    Ok(true)
}

pub(crate) fn remove_group_creation_operation(
    tx: &impl WasmSqlBackend,
    operation_id: &str,
) -> Result<(), MLSError> {
    tx.delete_account_meta(&group_creation_key(operation_id))?;
    let mut operation_ids = group_creation_operation_ids(tx)?;
    operation_ids.retain(|id| id != operation_id);
    if operation_ids.is_empty() {
        tx.delete_account_meta(GROUP_CREATIONS_KEY)
    } else {
        tx.put_account_meta(
            GROUP_CREATIONS_KEY,
            &serde_json::to_string(&operation_ids)?,
            now_ms(),
        )
    }
}

pub(crate) fn remove_group_creation_journal(
    tx: &impl WasmSqlBackend,
    conversation_id: &str,
) -> Result<(), MLSError> {
    if let Some((operation_id, _)) = group_creation_for_conversation(tx, conversation_id)? {
        remove_group_creation_operation(tx, &operation_id)?;
    }
    Ok(())
}

/// Send journal: the exact signed body and archive copy of one candidate MLS generation, written
/// with the sender-ratchet advance before HTTP. The accepted-counter watermark advances only
/// after a verified response/echo or `StaleSend` proof.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct PendingApplicationSend {
    pub(crate) body: Value,
    pub(crate) archive: QueuedLabyrinthArchivePayload,
}

/// `account_meta` key of the send journal for `message_id` in `conversation_id`.
pub(crate) fn pending_send_key(conversation_id: &str, message_id: &str) -> String {
    format!("application_send:{conversation_id}:{message_id}")
}

/// Prior-coordinate inputs required to build canonical commit AAD and re-encrypt carried metadata.
pub(crate) struct CommitStageContext<'a> {
    pub(crate) conversation_id: &'a str,
    pub(crate) convo_uuid: &'a uuid::Uuid,
    pub(crate) group_id: &'a [u8],
    pub(crate) transition_uuid: &'a uuid::Uuid,
    pub(crate) prior_gen: i64,
    pub(crate) prior_sv: i64,
    pub(crate) prior_epoch: u64,
    pub(crate) prior_gch: &'a [u8],
    pub(crate) prior_ctag: &'a [u8],
}

/// Owned MLS commit artifacts returned synchronously from [`stage_mls_commit_in_overlay`] before
/// any `.await`, satisfying `deny(clippy::await_holding_refcell_ref)`.
pub(crate) struct StagedMlsCommit {
    pub(crate) commit_aad_val: Value,
    pub(crate) commit_bytes: Vec<u8>,
    pub(crate) welcome_bytes: Option<Vec<u8>>,
    pub(crate) next_epoch: u64,
    pub(crate) next_gch: [u8; 32],
    pub(crate) next_ctag: Vec<u8>,
    pub(crate) carried_snap: Value,
}

/// Operation-specific fields for a Commit-bearing transition envelope.
pub(crate) struct CommitTransitionSpec {
    pub(crate) body_type: &'static str,
    pub(crate) signature_domain: &'static str,
    pub(crate) manifest: Value,
    pub(crate) leave_request_id: Option<String>,
    pub(crate) recovery_request_id: Option<String>,
    pub(crate) removed_participant_did: Option<String>,
}

struct SubmitTokenWarming<'a> {
    nsid: &'a str,
    estimated_commits: usize,
    remaining_commits: &'a std::cell::Cell<usize>,
}

struct RemoveMembersCommitParams<'a> {
    conversation_id: &'a str,
    convo_uuid: &'a uuid::Uuid,
    group_id: &'a [u8],
    prior: Value,
    prior_gen: i64,
    prior_sv: i64,
    prior_epoch: u64,
    prior_gch: &'a [u8],
    prior_ctag: &'a [u8],
    session_token: &'a str,
    canonical_dev_id: &'a str,
    signer: &'a SignatureKeyPair,
    auth_gen: i64,
    token_warming: Option<SubmitTokenWarming<'a>>,
}

enum MemberRemovalCommitOutcome {
    NoTargets,
    Submitted(Result<bool, MLSError>),
}

/// Shared inputs for assembling a signed Commit transition body and its journaled
/// [`chat_wire::PendingCommitTransition`].
pub(crate) struct CommitEnvelopeParams<'a> {
    pub(crate) conversation_id: &'a str,
    pub(crate) transition_id: String,
    pub(crate) group_id: &'a [u8],
    pub(crate) prior_gen: i64,
    pub(crate) prior_sv: i64,
    pub(crate) prior: Value,
    pub(crate) actor_did: &'a str,
    pub(crate) actor_device_id: &'a str,
    pub(crate) signer_public_key: &'a [u8],
    pub(crate) auth_gen: i64,
    pub(crate) staged: StagedMlsCommit,
    pub(crate) kv_batch: KvWriteBatch,
    pub(crate) spec: CommitTransitionSpec,
}

/// Executes the invariant MLS commit staging sequence synchronously inside the caller's existing
/// `KvWriteOverlay` scope:
/// 1. Carry forward metadata snapshot plaintext from the current epoch.
/// 2. Build canonical commit AAD and set it on `group`.
/// 3. Run the caller's commit callback (`group.remove_members` or `group.commit_builder`).
/// 4. Merge the pending commit and clear `group.set_aad(Vec::new())`.
/// 5. Serialize commit (and optional welcome) bytes.
/// 6. Compute next epoch, group context hash, and confirmation tag.
/// 7. Re-encrypt carried metadata snapshot for the next epoch.
pub(crate) fn stage_mls_commit_in_overlay<B, P, F>(
    backend: &B,
    group: &mut MlsGroup,
    provider: &P,
    ctx: &CommitStageContext<'_>,
    build_commit: F,
) -> Result<StagedMlsCommit, MLSError>
where
    B: WasmSqlBackend,
    P: OpenMlsProvider,
    F: FnOnce(&mut MlsGroup, &P) -> Result<(MlsMessageOut, Option<MlsMessageOut>), MLSError>,
{
    let prior_metadata = wasm_archive_policy::metadata_snapshot_plaintext_for_carry_forward(
        backend,
        ctx.conversation_id,
        group,
        provider,
    )?;
    let aad_prior = chat_wire::build_aad_prior_coordinate(
        ctx.convo_uuid,
        ctx.group_id,
        ctx.prior_gen,
        ctx.prior_sv,
        ctx.prior_epoch as i64,
        ctx.prior_gch,
        ctx.prior_ctag,
    );
    let commit_aad_val = json!({
        "protocolVersion": "1",
        "conversationId": STANDARD.encode(ctx.convo_uuid.as_bytes()),
        "generation": ctx.prior_gen,
        "transitionId": STANDARD.encode(ctx.transition_uuid.as_bytes()),
        "prior": aad_prior,
    });
    let commit_aad_bytes = canonical_commit_aad_bytes(&commit_aad_val)
        .map_err(|e| MLSError::Cryptography(format!("canonical_commit_aad_bytes: {e}")))?;
    group.set_aad(commit_aad_bytes);
    let (commit_msg, welcome_msg) = match build_commit(group, provider) {
        Ok(msgs) => msgs,
        Err(err) => {
            group.set_aad(Vec::new());
            return Err(err);
        }
    };
    let merge_result = group
        .merge_pending_commit(provider)
        .map_err(|e| MLSError::Cryptography(format!("merge_pending_commit: {e:?}")));
    group.set_aad(Vec::new());
    merge_result?;
    let commit_bytes = commit_msg
        .tls_serialize_detached()
        .map_err(|e| MLSError::Internal(format!("serialize commit: {e:?}")))?;
    let welcome_bytes = welcome_msg
        .map(|welcome| {
            welcome
                .tls_serialize_detached()
                .map_err(|e| MLSError::Internal(format!("serialize welcome: {e:?}")))
        })
        .transpose()?;
    let next_epoch = group.epoch().as_u64();
    let (next_gch, next_ctag) = chat_wire::compute_group_context_hash_and_tag(group, provider)?;
    let carried_snap = wasm_archive_policy::reencrypt_metadata_snapshot_for_epoch(
        prior_metadata,
        group,
        provider,
        &wasm_archive_policy::EpochSnapshotTarget {
            group_id: ctx.group_id,
            convo_uuid: ctx.convo_uuid,
            generation: ctx.prior_gen,
            target_epoch: next_epoch,
            next_gch: &next_gch,
            next_ctag: &next_ctag,
        },
    )?;
    Ok(StagedMlsCommit {
        commit_aad_val,
        commit_bytes,
        welcome_bytes,
        next_epoch,
        next_gch,
        next_ctag,
        carried_snap,
    })
}

/// Builds the signed wire body and [`chat_wire::PendingCommitTransition`] for any Commit-bearing
/// transition, always canonicalizing `next` via [`chat_wire::canonicalize_wire_coordinate`].
pub(crate) fn build_commit_transition_envelope(
    params: CommitEnvelopeParams<'_>,
) -> Result<(Value, chat_wire::PendingCommitTransition), MLSError> {
    build_commit_transition_envelope_at(params, chat_wire::now_rfc3339_millis())
}

fn build_commit_transition_envelope_at(
    params: CommitEnvelopeParams<'_>,
    signed_at: String,
) -> Result<(Value, chat_wire::PendingCommitTransition), MLSError> {
    let CommitEnvelopeParams {
        conversation_id,
        transition_id,
        group_id,
        prior_gen,
        prior_sv,
        prior,
        actor_did,
        actor_device_id,
        signer_public_key,
        auth_gen,
        staged,
        kv_batch,
        spec,
    } = params;

    let raw_next_coords = json!({
        "conversationId": conversation_id,
        "generation": prior_gen,
        "stateVersion": prior_sv + 1,
        "groupId": { "$bytes": STANDARD.encode(group_id) },
        "epoch": staged.next_epoch,
        "groupContextHash": { "$bytes": STANDARD.encode(staged.next_gch) },
        "confirmationTag": { "$bytes": STANDARD.encode(&staged.next_ctag) },
        "lifecycle": "active",
    });
    let next_coords = chat_wire::canonicalize_wire_coordinate(&raw_next_coords, None)?;
    let commit_sha256: [u8; 32] = Sha256::digest(&staged.commit_bytes).into();

    let mut body = json!({
        "$type": spec.body_type,
        "signatureDomain": spec.signature_domain,
        "transitionId": transition_id,
        "idempotencyKey": transition_id,
        "actorDid": actor_did,
        "actorDeviceId": actor_device_id,
        "keyId": derive_key_id(signer_public_key),
        "authGeneration": auth_gen,
        "signedAt": signed_at,
        "prior": prior,
        "next": next_coords,
        "aad": staged.commit_aad_val,
        "manifest": spec.manifest,
        "commit": {
            "framing": "mlsMessage",
            "contentType": "publicMessageCommit",
            "bytes": { "$bytes": STANDARD.encode(&staged.commit_bytes) },
            "sha256": STANDARD.encode(commit_sha256),
        },
        "metadataSnapshot": staged.carried_snap,
    });
    if let Some(obj) = body.as_object_mut() {
        if let Some(leave_request_id) = spec.leave_request_id {
            obj.insert(
                "leaveRequestId".to_string(),
                Value::String(leave_request_id),
            );
        }
        if let Some(recovery_request_id) = spec.recovery_request_id {
            obj.insert(
                "recoveryRequestId".to_string(),
                Value::String(recovery_request_id),
            );
        }
    }

    let pending = chat_wire::PendingCommitTransition {
        conversation_id: conversation_id.to_string(),
        transition_id,
        commit_sha256,
        prior,
        next: next_coords,
        kv_batch,
        removed_participant_did: spec.removed_participant_did,
    };

    Ok((body, pending))
}

/// `account_meta` journal of this device's own Commit-bearing transition `transition_id` in
/// `conversation_id`: JSON of [`chat_wire::PendingCommitTransition`], written before HTTP. A
/// verified answer applies it ([`WasmMlsClient::submit_own_commit`]); otherwise the own echo in
/// sync, looked up by its signed `transitionId`, does. Keyed per transition so a later attempt
/// never replaces an earlier one that `mls-ds` may already have sequenced.
fn commit_transition_key(conversation_id: &str, transition_id: &str) -> String {
    format!("commit_transition:{conversation_id}:{transition_id}")
}

/// `account_meta` index of `conversation_id`'s outstanding own-Commit journals: a JSON array of
/// transition ids, written in the same transaction as each journal and absent when none.
fn commit_transitions_key(conversation_id: &str) -> String {
    format!("commit_transitions:{conversation_id}")
}

fn commit_transition_ids(tx: &impl WasmSqlBackend, cid: &str) -> Result<Vec<String>, MLSError> {
    tx.get_account_meta(&commit_transitions_key(cid))?
        .map(|raw| serde_json::from_str(&raw))
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(|e| MLSError::Internal(format!("parse own-Commit journal index: {e}")))
}

fn put_commit_transition_ids(
    tx: &impl WasmSqlBackend,
    cid: &str,
    ids: &[String],
) -> Result<(), MLSError> {
    let key = commit_transitions_key(cid);
    if ids.is_empty() {
        return tx.delete_account_meta(&key);
    }
    tx.put_account_meta(&key, &serde_json::to_string(ids)?, now_ms())
}

/// Journal `pending` and list it in its conversation's index, in the caller's transaction.
fn put_commit_transition(
    tx: &impl WasmSqlBackend,
    pending: &chat_wire::PendingCommitTransition,
) -> Result<(), MLSError> {
    let (cid, id) = (&pending.conversation_id, &pending.transition_id);
    let raw = serde_json::to_string(pending)
        .map_err(|e| MLSError::Internal(format!("serialize pending commit: {e}")))?;
    tx.put_account_meta(&commit_transition_key(cid, id), &raw, now_ms())?;
    let mut ids = commit_transition_ids(tx, cid)?;
    if !ids.contains(id) {
        ids.push(id.clone());
    }
    put_commit_transition_ids(tx, cid, &ids)
}

/// `cid`'s outstanding journal of own transition `transition_id`.
pub(crate) fn get_commit_transition(
    tx: &impl WasmSqlBackend,
    cid: &str,
    transition_id: &str,
) -> Result<Option<chat_wire::PendingCommitTransition>, MLSError> {
    tx.get_account_meta(&commit_transition_key(cid, transition_id))?
        .map(|raw| serde_json::from_str(&raw))
        .transpose()
        .map_err(|e| MLSError::Internal(format!("parse pending commit: {e}")))
}

/// Erase `cid`'s journal of `transition_id` and unlist it, in the caller's transaction.
fn remove_commit_transition(
    tx: &impl WasmSqlBackend,
    cid: &str,
    transition_id: &str,
) -> Result<(), MLSError> {
    tx.delete_account_meta(&commit_transition_key(cid, transition_id))?;
    let mut ids = commit_transition_ids(tx, cid)?;
    ids.retain(|id| id != transition_id);
    put_commit_transition_ids(tx, cid, &ids)
}

/// Erase, in the caller's transaction, every `cid` journal staged from a prior the local MLS
/// state `(generation, epoch)` has moved past (an older generation, or the same generation at
/// an older epoch), or all of them once this device is removed or the conversation closed:
/// their staged epoch keys can never land and must not linger.
pub(crate) fn prune_commit_transitions(
    tx: &impl WasmSqlBackend,
    cid: &str,
    generation: i64,
    epoch: i64,
    removed: bool,
) -> Result<(), MLSError> {
    for id in commit_transition_ids(tx, cid)? {
        let superseded = get_commit_transition(tx, cid, &id)?.is_none_or(|pending| {
            let prior = &pending.prior;
            removed
                || (
                    prior["generation"].as_i64().unwrap_or_default(),
                    prior["epoch"].as_i64().unwrap_or_default(),
                ) < (generation, epoch)
        });
        if superseded {
            remove_commit_transition(tx, cid, &id)?;
        }
    }
    Ok(())
}

/// `account_meta` index of `conversation_id`'s outstanding zero-leaf participant removals:
/// a sorted, deduplicated JSON array of user DIDs awaiting Step 2 (`#policyTransitionBody`
/// `#removeParticipant`) after their MLS leaves are removed.
fn participant_removals_key(conversation_id: &str) -> String {
    format!("participant_removals:{conversation_id}")
}

fn participant_removal_dids(tx: &impl WasmSqlBackend, cid: &str) -> Result<Vec<String>, MLSError> {
    tx.get_account_meta(&participant_removals_key(cid))?
        .map(|raw| serde_json::from_str(&raw))
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(|e| MLSError::Internal(format!("parse participant removal intents: {e}")))
}

fn put_participant_removal_dids(
    tx: &impl WasmSqlBackend,
    cid: &str,
    dids: &[String],
) -> Result<(), MLSError> {
    let key = participant_removals_key(cid);
    if dids.is_empty() {
        return tx.delete_account_meta(&key);
    }
    tx.put_account_meta(&key, &serde_json::to_string(dids)?, now_ms())
}

pub(crate) fn put_participant_removal(
    tx: &impl WasmSqlBackend,
    cid: &str,
    target_did: &str,
) -> Result<(), MLSError> {
    let mut dids = participant_removal_dids(tx, cid)?;
    if !dids.iter().any(|d| d == target_did) {
        dids.push(target_did.to_owned());
        dids.sort();
    }
    put_participant_removal_dids(tx, cid, &dids)
}

fn remove_participant_removal(
    tx: &impl WasmSqlBackend,
    cid: &str,
    target_did: &str,
) -> Result<(), MLSError> {
    let mut dids = participant_removal_dids(tx, cid)?;
    dids.retain(|d| d != target_did);
    put_participant_removal_dids(tx, cid, &dids)
}

fn clear_participant_removals(tx: &impl WasmSqlBackend, cid: &str) -> Result<(), MLSError> {
    tx.delete_account_meta(&participant_removals_key(cid))
}

/// `account_meta` journal of this device's signed close of `conversation_id`: the exact
/// `signedRequest` JSON, written before HTTP and only ever replayed byte for byte.
pub(crate) fn conversation_close_key(conversation_id: &str) -> String {
    format!("conversation_close:{conversation_id}")
}

/// Whether `mls-ds` refused a POST for good: a semantic 4xx (e.g. `StaleCoordinates`) in a
/// `ds_post_json` failure ("POST <nsid> returned HTTP <status>: <body>"). A lost answer, a 5xx,
/// a transient refusal (`408`, `425`, `429`, `CapacityUnavailable`) or an unverifiable 2xx is not.
/// `400 KeyPackageInventoryLimitReached`: the device's server-side inventory is already full,
/// so a replenishment is a no-op success, never a failure to retry.
pub(crate) fn is_inventory_full(error: &MLSError) -> bool {
    matches!(
        crate::wasm_client_group_creation::http_refusal(error),
        Some((400, Some(code))) if code == "KeyPackageInventoryLimitReached"
    )
}

pub(crate) fn is_terminal_refusal(error: &MLSError) -> bool {
    let MLSError::Internal(message) = error else {
        return false;
    };
    let Some((status, body)) = message
        .split_once(" returned HTTP ")
        .and_then(|(_, rest)| rest.split_once(": "))
    else {
        return false;
    };
    let Ok(status) = status.parse::<u16>() else {
        return false;
    };
    let failure = serde_json::from_str::<Value>(body).ok();
    let code = failure.as_ref().and_then(|f| f["error"].as_str());
    (400..500).contains(&status) && !is_transient_wire_failure(status, code)
}

/// The 2xx answer to this device's close `sent` (the exact `signedRequest` it POSTed): a
/// `conversationCloseEntry` of `conversation_id` carrying exactly that signed request. Returns
/// the entry seq.
fn verify_own_close_answer(
    answer: &Value,
    sent: &Value,
    conversation_id: &str,
) -> Result<i64, MLSError> {
    let refused =
        |what: String| MLSError::Cryptography(format!("unverified answer to own close: {what}"));
    let read = |value: &Value, name: &str| -> Result<Value, MLSError> {
        dr_transcript::normalize_read_presentation(&serde_json::to_vec(value)?, name, false)
            .map_err(|e| refused(format!("{name}: {e}")))
    };
    let answer = answer.get("result").unwrap_or(answer);
    let mut entry = answer["entry"].clone();
    let (tag, _) = entry
        .as_object_mut()
        .map(|fields| (fields.remove("$type"), fields.remove("sequencerReceipt")))
        .unwrap_or_default();
    let entry = read(&entry, "conversationCloseEntry")?;
    if tag != Some(json!("blue.catbird.chat.defs#conversationCloseEntry"))
        || entry["conversationId"] != conversation_id
        || entry["signedRequest"] != read(sent, "signedConversationClose")?
    {
        return Err(refused(
            "its entry is not this device's signed close".into(),
        ));
    }
    entry["seq"]
        .as_i64()
        .ok_or_else(|| refused("entry seq".into()))
}

/// `account_meta` key set (to the device ID) from the moment `mls-ds` holds this device until its
/// PDS device and declaration records are both written.
const ENROLLMENT_PDS_RECORDS_PENDING: &str = "enrollment_pds_records_pending";
/// Prefix of the error `enrollDevice` returns while those PDS writes are still owed.
const DEVICE_RECORD_PENDING_ERROR: &str = "DeviceRecordPending";
/// Waits between attempts to write the PDS device record within one `enrollDevice` call.
const DEVICE_RECORD_RETRY_DELAYS_MS: [f64; 3] = [400.0, 1_200.0, 3_600.0];

impl WasmMlsClient {
    /// `mls-ds` bootstrap, mirroring catbird-mls `enroll_device_live`: completion is bound to
    /// `auth_generation`, the canonical device ID and signer key. A retry after a lost response
    /// resumes: `enrollDevice` is create-only and request-key revisions must advance by one, so it
    /// confirms what the DS already holds. The PDS device and declaration records are written only
    /// after `mls-ds` holds this device under this exact key, so a device ID registered under
    /// another key keeps its PDS record.
    pub(crate) async fn enroll_device_live(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        let pub_key = signer.public();
        let key_id = derive_key_id(pub_key);
        let enrollment_status = db.backend().get_account_meta("enrollment_status")?;
        let was_pending_approval = enrollment_status.as_deref() == Some("pending_approval");
        let pds_records_pending = db
            .backend()
            .get_account_meta(ENROLLMENT_PDS_RECORDS_PENDING)?
            .is_some();
        if let Some(auth_generation) = db.backend().get_account_meta("auth_generation")? {
            let bound_device = db.backend().get_account_meta("enrolled_device_id")?;
            let bound_key = db.backend().get_account_meta("enrolled_signer_key_id")?;
            if bound_device
                .as_deref()
                .is_some_and(|bound| bound != canonical_dev_id)
                || bound_key
                    .as_deref()
                    .is_some_and(|bound| bound != key_id.as_str())
            {
                return Err(MLSError::InvalidState(
                    "EnrollmentDeviceIdentityMismatch".into(),
                ));
            }
            if bound_device.as_deref() == Some(canonical_dev_id)
                && bound_key.as_deref() == Some(key_id.as_str())
                && !was_pending_approval
                && !pds_records_pending
            {
                return Ok(());
            }
            if bound_key.is_none() {
                let devices = self
                    .ds_signed_get(
                        session_token,
                        canonical_dev_id,
                        "blue.catbird.chat.getOwnDevices",
                        &[("actorDeviceId", canonical_dev_id), ("limit", "100")],
                        signer,
                    )
                    .await?;
                let own = own_enrolled_device_entry(&devices, canonical_dev_id, pub_key)
                    .ok_or_else(|| {
                        MLSError::InvalidState("EnrollmentDeviceIdentityMismatch".into())
                    })?;
                if own
                    .pointer("/device/authGeneration")
                    .or_else(|| own.get("authGeneration"))
                    .and_then(Value::as_i64)
                    != auth_generation.parse::<i64>().ok()
                {
                    return Err(MLSError::InvalidState(
                        "EnrollmentDeviceIdentityMismatch".into(),
                    ));
                }
                let ts = now_ms();
                db.write_tx(|tx| {
                    tx.put_account_meta("enrolled_device_id", canonical_dev_id, ts)?;
                    tx.put_account_meta("enrolled_signer_key_id", &key_id, ts)
                })?;
                return Ok(());
            }
        }

        let now_s = now_secs();
        let key_packages_json = db.write_tx(|tx| {
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let scoped_id = format!("{}#{}", self.account_did, canonical_dev_id);
            let cred_with_key = CredentialWithKey {
                credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                signature_key: pub_key.into(),
            };
            let floor = self.own_partridge_floor()?;
            let mut items: Vec<(Vec<u8>, Value)> = Vec::with_capacity(2);
            for _ in 0..2 {
                let kp_bundle = catbird_mls::client::apply_partridge_leaf_ext_to_kp_builder(
                    KeyPackage::builder(),
                    floor.as_ref(),
                )?
                .key_package_lifetime(Lifetime::init(
                    now_s.saturating_sub(60),
                    now_s + 29 * 86_400,
                ))
                .build(CIPHERSUITE, &provider, signer, cred_with_key.clone())
                .map_err(|e| MLSError::Cryptography(format!("build enroll KP: {e:?}")))?;
                let kp_bytes = MlsMessageOut::from(kp_bundle.key_package().clone())
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("serialize enroll KP: {e:?}")))?;
                let kp_ref = kp_bundle
                    .key_package()
                    .hash_ref(provider.crypto())
                    .map_err(|e| MLSError::Cryptography(format!("hash_ref: {e:?}")))?
                    .as_slice()
                    .to_vec();
                let entry = json!({
                    "framing": "mlsMessage",
                    "contentType": "keyPackage",
                    "bytes": { "$bytes": STANDARD.encode(&kp_bytes) },
                    "sha256": STANDARD.encode(Sha256::digest(&kp_bytes)),
                    "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
                });
                items.push((kp_ref, entry));
            }
            items.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(items.into_iter().map(|(_, v)| v).collect::<Vec<_>>())
        })?;

        let idem = uuid::Uuid::new_v4().to_string();
        let enroll_body = json!({
            "$type": "blue.catbird.chat.defs#deviceEnrollmentBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-ENROLL\0",
            "actorDid": self.account_did,
            "deviceId": canonical_dev_id,
            "deviceName": "Catmos Web",
            "keyId": key_id,
            "signaturePublicKey": { "$bytes": STANDARD.encode(pub_key) },
            "expectedAuthGeneration": 0,
            "capability": {
                "protocolVersion": "1",
                "mlsVersion": "1.0",
                "cipherSuite": CIPHERSUITE_NAME,
                "credentialType": "basic",
                "addByValue": "supported",
                "updatePath": "supported",
                "removeByValue": "supported",
                "ratchetTreeGroupInfo": "supported",
                "externalPubGroupInfo": "presentButExternalCommitsForbidden",
                "applicationFrameProfile": "dagCborApplication1",
                "controlProfile": "publicGroup1",
                "attachmentProfile": "aes256GcmBlob1",
                "metadataProfile": "exporterAes256Gcm1",
                "typingProfile": "signedClearEphemeral1"
            },
            "keyPackages": key_packages_json,
            "idempotencyKey": idem,
            "signedAt": chat_wire::now_rfc3339_millis(),
        });

        let (enroll_resp, request_keys_published) = match self
            .submit_signed_chat_op(
                session_token,
                canonical_dev_id,
                None,
                CanonicalOperation::EnrollDevice,
                &enroll_body,
                signer,
            )
            .await
        {
            Ok(resp) => (resp, false),
            // An earlier attempt registered this device, but its response was lost.
            Err(e) if e.to_string().contains(r#""error":"DeviceAlreadyExists""#) => {
                // ponytail: first page only (100 items; accounts hold at most 20 active
                // devices); follow `nextPageCursor` if revoked devices ever push this one past it.
                let devices = self
                    .ds_signed_get(
                        session_token,
                        canonical_dev_id,
                        "blue.catbird.chat.getOwnDevices",
                        &[("actorDeviceId", canonical_dev_id), ("limit", "100")],
                        signer,
                    )
                    .await?;
                let own = own_enrolled_device_entry(&devices, canonical_dev_id, pub_key)
                    .cloned()
                    .ok_or_else(|| {
                        MLSError::InvalidState(format!(
                            "DeviceAlreadyExists: mls-ds holds device {canonical_dev_id} under another key"
                        ))
                    })?;
                let published = own.get("directRequestKeyPool").is_some();
                (own, published)
            }
            Err(e) => return Err(e),
        };
        let dev_view = enroll_resp.get("device").unwrap_or(&enroll_resp);
        let status_str = dev_view["status"].as_str().unwrap_or("");
        let auth_gen = dev_view
            .get("authGeneration")
            .and_then(Value::as_i64)
            .or_else(|| enroll_resp.get("authGeneration").and_then(Value::as_i64))
            .filter(|g| *g >= 1)
            .ok_or_else(|| {
                MLSError::Internal("enrollDevice response missing valid authGeneration >= 1".into())
            })?;
        // The key-mismatch check precedes every PDS write: a fresh answer or an adopted
        // enrollment naming another device or key leaves both PDS records untouched.
        if own_enrolled_device_entry(
            &json!({ "items": [&enroll_resp] }),
            canonical_dev_id,
            pub_key,
        )
        .is_none()
        {
            return Err(MLSError::InvalidState(
                "EnrollmentDeviceIdentityMismatch".into(),
            ));
        }
        let is_pending_approval = status_str == "pending_approval";

        // `mls-ds` now holds this device, so the enrollment cannot be abandoned: the marker
        // survives a reload until both PDS records exist, and the next `enrollDevice` call
        // (answered `DeviceAlreadyExists`, adopted above) resumes the writes.
        db.write_tx(|tx| {
            tx.put_account_meta(ENROLLMENT_PDS_RECORDS_PENDING, canonical_dev_id, now_ms())
        })?;
        self.write_pds_device_record_with_backoff(session_token, canonical_dev_id, pub_key)
            .await?;

        let decl_rec = chat_wire::build_pds_chat_declaration_put_record_body(
            &self.account_did,
            &self.home_ds_did,
        )?;
        let (st2, b2) = self
            .pds_post_json(session_token, "/xrpc/com.atproto.repo.putRecord", decl_rec)
            .await?;
        if !(200..300).contains(&st2) {
            return Err(MLSError::Internal(format!(
                "{DEVICE_RECORD_PENDING_ERROR}: putRecord blue.catbird.chat.declaration HTTP {st2}: {}",
                String::from_utf8_lossy(&b2)
            )));
        }
        db.write_tx(|tx| {
            tx.delete_account_meta(ENROLLMENT_PDS_RECORDS_PENDING)?;
            tx.put_account_meta(
                &format!("recognized_own_device:{canonical_dev_id}"),
                &hex::encode(pub_key),
                now_ms(),
            )
        })?;

        let ts = now_ms();
        // Real `mls-ds` rejects `publishDirectRequestKeys` (400 PreparationConflict) and
        // `replenishKeyPackages` (403 NotAuthorized) while a 2nd+ device is `pending_approval`.
        // Re-running `enrollDevice` after approval hits `DeviceAlreadyExists` ->
        // `own_enrolled_device_entry`, sees `directRequestKeyPool.is_none()` and
        // `is_pending_approval == false`, publishes request keys, clears `enrollment_status`,
        // and replenishes KeyPackages.
        if !request_keys_published && !is_pending_approval {
            let dr_exact_request = db.write_tx(|tx| {
                let provider =
                    OpenMlsKvProvider::new(catbird_mls::storage::OpenMlsKvStorage::new(tx))?;
                let (raw_pub_rec, _) = build_request_key_publication_with_partridge_ext(
                    &provider,
                    signer,
                    &DirectRequestKeyPublicationInput {
                        actor_did: self.account_did.clone(),
                        actor_device_id: canonical_dev_id.to_string(),
                        auth_generation: auth_gen,
                        revision: 1,
                        enabled: true,
                        count: 8,
                    },
                    now_s as i64,
                    self.own_partridge_floor()?.as_ref(),
                )?;
                let parsed_rec: DirectRequestKeyPublication = serde_json::from_slice(&raw_pub_rec)
                    .map_err(|e| {
                        MLSError::Internal(format!("parse DirectRequestKeyPublication: {e}"))
                    })?;
                Ok(parsed_rec.exact_request)
            })?;
            let _ = self
                .ds_post_json(
                    session_token,
                    "blue.catbird.chat.publishDirectRequestKeys",
                    dr_exact_request,
                )
                .await?;
        }
        // Persist the authoritative completion binding atomically.
        db.write_tx(|tx| {
            tx.put_account_meta("auth_generation", &auth_gen.to_string(), ts)?;
            tx.put_account_meta("enrolled_device_id", canonical_dev_id, ts)?;
            if is_pending_approval {
                tx.put_account_meta("enrollment_status", "pending_approval", ts)?;
            } else if was_pending_approval {
                tx.delete_account_meta("enrollment_status")?;
            }
            tx.put_account_meta("enrolled_signer_key_id", &key_id, ts)
        })?;
        if !is_pending_approval {
            let _ = self.replenish_key_packages_impl(4).await?;
        }
        Ok(())
    }

    pub(crate) fn is_device_pending_approval_impl(&self) -> Result<bool, MLSError> {
        Ok(self
            .require_db_mls()?
            .backend()
            .get_account_meta("enrollment_status")?
            .as_deref()
            == Some("pending_approval"))
    }

    /// Whether `mls-ds` holds this device while its PDS device or declaration record is still
    /// unwritten. Other devices verify the PDS device record before approving this one, so the
    /// caller keeps calling `enrollDevice` until this clears.
    pub(crate) fn is_device_record_pending_impl(&self) -> Result<bool, MLSError> {
        Ok(self
            .require_db_mls()?
            .backend()
            .get_account_meta(ENROLLMENT_PDS_RECORDS_PENDING)?
            .is_some())
    }

    /// Write `blue.catbird.chat.device/{device_id}`, retrying a failed write after each of
    /// `DEVICE_RECORD_RETRY_DELAYS_MS`. A record already holding this key counts as written; one
    /// holding another key is `EnrollmentPdsRecordConflict`, which no retry can fix, so it
    /// drops the pending marker. Running out of attempts leaves the marker for the next call.
    async fn write_pds_device_record_with_backoff(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        pub_key: &[u8],
    ) -> Result<(), MLSError> {
        let mut delays = DEVICE_RECORD_RETRY_DELAYS_MS.iter();
        loop {
            match self
                .write_pds_device_record_once(session_token, canonical_dev_id, pub_key)
                .await
            {
                Ok(()) => return Ok(()),
                Err(conflict @ MLSError::InvalidState(_)) => {
                    self.require_db_mls()?
                        .write_tx(|tx| tx.delete_account_meta(ENROLLMENT_PDS_RECORDS_PENDING))?;
                    return Err(conflict);
                }
                Err(error) => match delays.next() {
                    Some(delay_ms) => sleep_ms(*delay_ms).await,
                    None => {
                        return Err(MLSError::Internal(format!(
                            "{DEVICE_RECORD_PENDING_ERROR}: {error}"
                        )))
                    }
                },
            }
        }
    }

    /// One `createRecord` attempt. `InvalidState` is the only failure a retry cannot fix.
    async fn write_pds_device_record_once(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        pub_key: &[u8],
    ) -> Result<(), MLSError> {
        let dev_rec = chat_wire::build_pds_device_put_record_body(
            &self.account_did,
            canonical_dev_id,
            pub_key,
        )?;
        let (status, body) = self
            .pds_post_json(
                session_token,
                "/xrpc/com.atproto.repo.createRecord",
                dev_rec,
            )
            .await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        let create_failed = || {
            MLSError::Internal(format!(
                "createRecord blue.catbird.chat.device HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            ))
        };
        // A PDS answers a duplicate `createRecord` with 400, 409 or 500: an earlier attempt
        // whose answer was lost may already have written the record.
        if !matches!(status, 400 | 409 | 500) {
            return Err(create_failed());
        }
        let get_path = format!(
            "/xrpc/com.atproto.repo.getRecord?repo={}&collection=blue.catbird.chat.device&rkey={}",
            chat_wire::urlencode_form_component(&self.account_did),
            chat_wire::urlencode_form_component(canonical_dev_id),
        );
        let (get_status, _, get_bytes) = self.pds_get(session_token, &get_path).await?;
        if !(200..300).contains(&get_status) {
            return Err(create_failed());
        }
        let existing: Value = serde_json::from_slice(&get_bytes)
            .map_err(|e| MLSError::Internal(format!("parse existing chat.device record: {e}")))?;
        if !chat_wire::pds_device_record_matches(&existing["value"], pub_key) {
            return Err(MLSError::InvalidState("EnrollmentPdsRecordConflict".into()));
        }
        Ok(())
    }

    pub(crate) async fn approve_device_impl(&self, target_device_id: &str) -> Result<(), MLSError> {
        if self.is_device_pending_approval_impl()? {
            return Err(MLSError::PendingDeviceAccess {
                reason: "DevicePendingApproval".into(),
            });
        }
        let target_uuid = uuid_v4(target_device_id, "targetDeviceId")?;
        let canonical_target = target_uuid.hyphenated().to_string();
        let (session_token, actor_dev_id) = self.require_live_session()?;
        if canonical_target == actor_dev_id {
            return Err(MLSError::invalid_input(
                "cannot self-approve the current device",
            ));
        }
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let own_devices = self
            .ds_signed_get(
                &session_token,
                &actor_dev_id,
                "blue.catbird.chat.getOwnDevices",
                &[("actorDeviceId", &actor_dev_id), ("limit", "100")],
                &signer,
            )
            .await?;
        let items = own_devices
            .get("items")
            .and_then(Value::as_array)
            .ok_or_else(|| MLSError::Internal("getOwnDevices missing items array".into()))?;
        let target_item = items
            .iter()
            .find(|item| {
                item.pointer("/device/deviceId")
                    .or_else(|| item.get("deviceId"))
                    .and_then(Value::as_str)
                    == Some(canonical_target.as_str())
            })
            .ok_or_else(|| {
                MLSError::InvalidState(format!(
                    "target device {canonical_target} not found in getOwnDevices"
                ))
            })?;
        let dev_view = target_item.get("device").unwrap_or(target_item);
        let ds_pub_key = chat_wire::json_bytes(&dev_view["signaturePublicKey"])?;
        let target_auth_gen = dev_view["authGeneration"]
            .as_i64()
            .filter(|g| *g >= 1)
            .ok_or_else(|| {
                MLSError::Cryptography("target device missing valid authGeneration".into())
            })?;
        self.approve_device_with_key_impl(&canonical_target, &ds_pub_key, target_auth_gen)
            .await
    }

    pub(crate) async fn approve_device_with_key_impl(
        &self,
        target_device_id: &str,
        target_signature_public_key: &[u8],
        target_auth_generation: i64,
    ) -> Result<(), MLSError> {
        if self.is_device_pending_approval_impl()? {
            return Err(MLSError::PendingDeviceAccess {
                reason: "DevicePendingApproval".into(),
            });
        }
        let target_uuid = uuid_v4(target_device_id, "targetDeviceId")?;
        let canonical_target = target_uuid.hyphenated().to_string();
        if target_signature_public_key.len() != 32 {
            return Err(MLSError::invalid_input(
                "targetSignaturePublicKey must be a 32-byte Ed25519 key",
            ));
        }
        if target_auth_generation < 1 {
            return Err(MLSError::invalid_input("targetAuthGeneration must be >= 1"));
        }
        let (session_token, actor_dev_id) = self.require_live_session()?;
        if canonical_target == actor_dev_id {
            return Err(MLSError::invalid_input(
                "cannot self-approve the current device",
            ));
        }
        let authorized_pds = self
            .verify_peer_device_keys_via_pds(&session_token, &self.account_did)
            .await?;
        let pds_match = authorized_pds
            .iter()
            .find(|(dev_id, _)| dev_id == &canonical_target)
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "target device {canonical_target} missing verified PDS blue.catbird.chat.device record"
                ))
            })?;
        if pds_match.1 != target_signature_public_key {
            return Err(MLSError::Cryptography(format!(
                "target device {canonical_target} signaturePublicKey mismatch between mls-ds and PDS"
            )));
        }
        let (signer, actor_auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let body = json!({
            "$type": "blue.catbird.chat.defs#deviceApprovalBody",
            "signatureDomain": "CATBIRD-CHAT-DEVICE-APPROVE\0",
            "actorDid": self.account_did,
            "actorDeviceId": actor_dev_id,
            "authGeneration": actor_auth_gen,
            "keyId": derive_key_id(signer.public()),
            "targetDeviceId": canonical_target,
            "targetKeyId": derive_key_id(target_signature_public_key),
            "targetAuthGeneration": target_auth_generation,
            "targetSignaturePublicKey": { "$bytes": STANDARD.encode(target_signature_public_key) },
            "idempotencyKey": uuid::Uuid::new_v4().to_string(),
            "signedAt": chat_wire::now_rfc3339_millis(),
        });
        let _ = self
            .submit_signed_chat_op(
                &session_token,
                &actor_dev_id,
                Some(actor_auth_gen),
                CanonicalOperation::ApproveDevice,
                &body,
                &signer,
            )
            .await?;
        // Persist local recognition and a signed `#siblingLeafApproval` certificate (`P0 S2b`)
        // for the explicitly approved sibling device (parity with native).
        let target_pk_arr: [u8; 32] = target_signature_public_key.try_into().map_err(|_| {
            MLSError::invalid_input("targetSignaturePublicKey must be a 32-byte Ed25519 key")
        })?;
        let sibling_proof = chat_wire::build_sibling_leaf_approval(
            &signer,
            &actor_dev_id,
            &self.account_did,
            &canonical_target,
            &target_pk_arr,
            target_auth_generation,
            &chat_wire::now_rfc3339_millis(),
        )?;
        let sibling_proof_json = serde_json::to_string(&sibling_proof)
            .map_err(|e| MLSError::Internal(format!("serialize siblingLeafApproval: {e}")))?;
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &format!("recognized_own_device:{canonical_target}"),
                &hex::encode(target_signature_public_key),
                ts,
            )?;
            tx.put_account_meta(
                &chat_wire::sibling_approval_issued_key(&canonical_target),
                &sibling_proof_json,
                ts,
            )
        })?;
        Ok(())
    }

    pub(crate) fn sign_sibling_leaf_approval_impl(
        &self,
        target_device_id: &str,
        target_signature_public_key: &[u8],
        target_auth_generation: i64,
    ) -> Result<String, MLSError> {
        let target_uuid = uuid_v4(target_device_id, "targetDeviceId")?;
        let canonical_target = target_uuid.hyphenated().to_string();
        let target_pk: [u8; 32] = target_signature_public_key.try_into().map_err(|_| {
            MLSError::invalid_input("targetSignaturePublicKey must be a 32-byte Ed25519 key")
        })?;
        if target_auth_generation < 1 {
            return Err(MLSError::invalid_input("targetAuthGeneration must be >= 1"));
        }
        let (_, actor_dev_id) = self.require_live_session()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let proof = chat_wire::build_sibling_leaf_approval(
            &signer,
            &actor_dev_id,
            &self.account_did,
            &canonical_target,
            &target_pk,
            target_auth_generation,
            &chat_wire::now_rfc3339_millis(),
        )?;
        serde_json::to_string(&proof)
            .map_err(|e| MLSError::Internal(format!("serialize siblingLeafApproval: {e}")))
    }

    pub(crate) fn issued_sibling_leaf_approval_impl(
        &self,
        target_device_id: &str,
    ) -> Result<Option<String>, MLSError> {
        let canonical_target = uuid_v4(target_device_id, "targetDeviceId")?
            .hyphenated()
            .to_string();
        self.require_db_mls()?
            .backend()
            .get_account_meta(&chat_wire::sibling_approval_issued_key(&canonical_target))
    }

    pub(crate) fn store_own_admission_proof_impl(&self, proof_json: &str) -> Result<(), MLSError> {
        let parsed: Value = serde_json::from_str(proof_json)
            .map_err(|e| MLSError::invalid_input(format!("invalid admissionProof JSON: {e}")))?;
        let ty = parsed.get("$type").and_then(Value::as_str);
        match ty {
            Some("blue.catbird.chat.defs#siblingLeafApproval") => {
                let local_device_id = self
                    .canonical_uuid_v4_device_id()
                    .ok_or_else(|| MLSError::invalid_input("device_id must be a UUIDv4"))?;
                let (signer, local_auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
                let local_pk: [u8; 32] = signer.public().try_into().map_err(|_| {
                    MLSError::Cryptography("local device signing key must be 32 bytes".into())
                })?;
                crate::security_policy::verify_own_sibling_leaf_approval_proof(
                    &parsed,
                    &self.account_did,
                    &local_device_id,
                    &local_pk,
                    local_auth_gen,
                )
                .map_err(MLSError::Cryptography)?;
            }
            Some("blue.catbird.chat.defs#recoveryChainProof") => {
                let _ = chat_wire::parse_recovery_chain_proof_wire(&parsed)?;
            }
            _ => {
                return Err(MLSError::invalid_input(
                    "admissionProof $type must be siblingLeafApproval or recoveryChainProof",
                ));
            }
        }
        let canonical = serde_json::to_string(&parsed)
            .map_err(|e| MLSError::Internal(format!("serialize admissionProof: {e}")))?;
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                chat_wire::OWN_ADMISSION_PROOF_META_KEY,
                &canonical,
                now_ms(),
            )
        })
    }

    pub(crate) async fn replenish_key_packages_impl(&self, count: u32) -> Result<u32, MLSError> {
        if self.is_device_pending_approval_impl()? {
            return Err(MLSError::PendingDeviceAccess {
                reason: "DevicePendingApproval".into(),
            });
        }
        let clamped = count.clamp(1, 32);
        let now_s = now_secs();
        let device_str = self
            .canonical_uuid_v4_device_id()
            .unwrap_or_else(|| self.device_id.clone());
        let db = self.require_db_mls()?;
        let (signer, auth_gen, kps_json) = db.write_tx(|tx| {
            let signer_raw = tx
                .get_labyrinth_state("device_signer_json")?
                .ok_or_else(|| MLSError::InvalidState("WasmMlsClient not enrolled".into()))?;
            let signer: SignatureKeyPair = serde_json::from_slice(&signer_raw)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let auth_gen = tx
                .get_account_meta("auth_generation")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            let provider = OpenMlsKvProvider::new(catbird_mls::storage::OpenMlsKvStorage::new(tx))?;
            let cred_with_key = CredentialWithKey {
                credential: BasicCredential::new(
                    format!("{}#{}", self.account_did, device_str).into_bytes(),
                )
                .into(),
                signature_key: signer.public().into(),
            };
            let floor = self.own_partridge_floor()?;
            let mut items: Vec<(Vec<u8>, Value)> = Vec::with_capacity(clamped as usize);
            for _ in 0..clamped {
                let bundle = catbird_mls::client::apply_partridge_leaf_ext_to_kp_builder(
                    KeyPackage::builder(),
                    floor.as_ref(),
                )?
                .key_package_lifetime(Lifetime::init(
                    now_s.saturating_sub(60),
                    now_s + 29 * 86_400,
                ))
                .build(CIPHERSUITE, &provider, &signer, cred_with_key.clone())
                .map_err(|e| MLSError::Cryptography(format!("build replenish KP: {e:?}")))?;
                let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("serialize replenish KP: {e:?}")))?;
                let kp_ref = bundle
                    .key_package()
                    .hash_ref(provider.crypto())
                    .map_err(|e| MLSError::Cryptography(format!("hash_ref: {e:?}")))?
                    .as_slice()
                    .to_vec();
                items.push((
                    kp_ref.clone(),
                    json!({
                        "framing": "mlsMessage",
                        "contentType": "keyPackage",
                        "bytes": { "$bytes": STANDARD.encode(&kp_bytes) },
                        "sha256": STANDARD.encode(Sha256::digest(&kp_bytes)),
                        "keyPackageRef": { "$bytes": STANDARD.encode(&kp_ref) },
                    }),
                ));
            }
            items.sort_by(|a, b| a.0.cmp(&b.0));
            Ok((
                signer,
                auth_gen,
                items.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
            ))
        })?;

        if let Some((session_token, canonical_dev_id)) = self.live_session() {
            let pub_key = signer.public();
            let idem = uuid::Uuid::new_v4().to_string();
            let body = json!({
                "$type": "blue.catbird.chat.defs#keyPackageReplenishmentBody",
                "signatureDomain": "CATBIRD-CHAT-DEVICE-REPLENISH\0",
                "actorDid": self.account_did,
                "actorDeviceId": canonical_dev_id,
                "authGeneration": auth_gen,
                "idempotencyKey": idem,
                "keyId": derive_key_id(pub_key),
                "keyPackages": kps_json,
                "signaturePublicKey": { "$bytes": STANDARD.encode(pub_key) },
                "signedAt": chat_wire::now_rfc3339_millis(),
            });
            match self
                .submit_signed_chat_op(
                    &session_token,
                    &canonical_dev_id,
                    Some(auth_gen),
                    CanonicalOperation::ReplenishKeyPackages,
                    &body,
                    &signer,
                )
                .await
            {
                Ok(_) => {}
                // The service already holds this device's full inventory: nothing to add.
                Err(error) if is_inventory_full(&error) => return Ok(0),
                Err(error) => return Err(error),
            }
        }
        Ok(clamped)
    }

    pub(crate) async fn create_group_impl(
        &self,
        conversation_id: String,
        sequencer_did: String,
        member_dids: Vec<String>,
        title: Option<String>,
        description: Option<String>,
    ) -> Result<ConversationRow, MLSError> {
        let mut peer_set = BTreeSet::new();
        for raw_did in member_dids {
            let trimmed = raw_did.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_account_did(trimmed)?;
            if norm != self.account_did {
                peer_set.insert(norm);
            }
        }
        let peers: Vec<String> = peer_set.into_iter().collect();

        let convo_uuid = uuid_v4(&conversation_id, "conversationId")?;
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        for peer in &peers {
            BareDid::parse(peer)
                .map_err(|e| MLSError::invalid_input(format!("invalid peer DID `{peer}`: {e}")))?;
        }
        let canonical_convo_id = convo_uuid.hyphenated().to_string();
        if let Some(conversation) = self
            .require_db_mls()?
            .backend()
            .get_conversation(&canonical_convo_id)?
        {
            return Ok(conversation);
        }
        if group_creation_for_conversation(self.require_db_mls()?.backend(), &canonical_convo_id)?
            .is_some()
        {
            return self
                .resume_pending_group_creation(&session_token, &canonical_convo_id)
                .await?
                .ok_or_else(|| MLSError::Internal("group creation journal disappeared".into()));
        }

        let is_untitle_one_to_one =
            peers.len() == 1 && title.as_deref().unwrap_or("").trim().is_empty();
        if is_untitle_one_to_one {
            // Before any network effect: a journaled attempt may still be inside `Retry-After`.
            return self
                .create_c33_direct_request_live(
                    &session_token,
                    &canonical_convo_id,
                    &canonical_dev_id,
                    &peers[0],
                    description,
                )
                .await;
        }

        // Verify PDS `blue.catbird.chat.device` keys (`I4`) for all participants up front.
        let _ = self
            .verify_peer_device_keys_batch(
                &session_token,
                std::iter::once(self.account_did.clone()).chain(peers.iter().cloned()),
            )
            .await?;

        self.create_group_or_channel_conversation_live(GroupCreationRequest {
            session_token: &session_token,
            canonical_convo_id: &canonical_convo_id,
            convo_uuid: &convo_uuid,
            sequencer_did: chat_wire::bare_sequencer_did(&sequencer_did),
            canonical_dev_id: &canonical_dev_id,
            peers: &peers,
            title,
            description,
            conversation_kind: "group",
            workspace_binding: None,
        })
        .await
    }

    pub(crate) async fn create_channel_conversation_impl(
        &self,
        conversation_id: String,
        sequencer_did: String,
        member_dids: Vec<String>,
        title: Option<String>,
        description: Option<String>,
        workspace_binding: catbird_mls::metadata::WorkspaceBinding,
    ) -> Result<ConversationRow, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        catbird_mls::metadata::validate_workspace_binding(&workspace_binding)?;

        let mut peer_set = BTreeSet::new();
        for raw_did in member_dids {
            let trimmed = raw_did.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_account_did(trimmed)?;
            if norm != self.account_did {
                peer_set.insert(norm);
            }
        }
        let peers: Vec<String> = peer_set.into_iter().collect();

        let convo_uuid = uuid_v4(&conversation_id, "conversationId")?;
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        for peer in &peers {
            BareDid::parse(peer)
                .map_err(|e| MLSError::invalid_input(format!("invalid peer DID `{peer}`: {e}")))?;
        }
        let canonical_convo_id = convo_uuid.hyphenated().to_string();
        if let Some(conversation) = self
            .require_db_mls()?
            .backend()
            .get_conversation(&canonical_convo_id)?
        {
            return Ok(conversation);
        }
        if group_creation_for_conversation(self.require_db_mls()?.backend(), &canonical_convo_id)?
            .is_some()
        {
            return self
                .resume_pending_group_creation(&session_token, &canonical_convo_id)
                .await?
                .ok_or_else(|| MLSError::Internal("group creation journal disappeared".into()));
        }

        self.verify_peer_device_keys_batch(
            &session_token,
            std::iter::once(self.account_did.clone()).chain(peers.iter().cloned()),
        )
        .await?;

        let row = self
            .create_group_or_channel_conversation_live(GroupCreationRequest {
                session_token: &session_token,
                canonical_convo_id: &canonical_convo_id,
                convo_uuid: &convo_uuid,
                sequencer_did: chat_wire::bare_sequencer_did(&sequencer_did),
                canonical_dev_id: &canonical_dev_id,
                peers: &peers,
                title: title.clone(),
                description: description.clone(),
                conversation_kind: "channel",
                workspace_binding: Some(workspace_binding.clone()),
            })
            .await?;

        // Ensure local `group_metadata` retains the sealed `workspace_binding`.
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            let existing = tx.get_group_metadata(&canonical_convo_id)?;
            let mut meta = existing
                .as_ref()
                .map(chat_wire::group_metadata_v1_from_row)
                .unwrap_or_else(|| {
                    GroupMetadataV1::new(
                        title.clone().unwrap_or_default(),
                        description.clone().unwrap_or_default(),
                    )
                });
            meta.workspace_binding = Some(workspace_binding.clone());
            tx.upsert_group_metadata(&chat_wire::group_metadata_row_from_v1(
                &canonical_convo_id,
                1,
                0,
                &meta,
                ts,
            )?)?;
            Ok(())
        })?;
        Ok(row)
    }

    async fn create_group_or_channel_conversation_live(
        &self,
        req: GroupCreationRequest<'_>,
    ) -> Result<ConversationRow, MLSError> {
        let GroupCreationRequest {
            session_token,
            canonical_convo_id,
            convo_uuid,
            sequencer_did,
            canonical_dev_id,
            peers,
            title,
            description,
            conversation_kind,
            workspace_binding,
        } = req;
        let group_id_bytes = random_array::<32>()?.to_vec();
        let now_s = now_secs();
        let ts = now_ms();
        let transition_id = uuid::Uuid::new_v4().to_string();
        let title_str = title.clone().unwrap_or_default();
        let desc_str = description.clone().unwrap_or_default();
        let db = self.require_db_mls()?;

        let (signer, auth_gen, ggi_bytes, gch, ctag, meta_snap_json, kv_batch) = {
            let backend = db.backend();
            let signer_raw = backend
                .get_labyrinth_state("device_signer_json")?
                .ok_or_else(|| MLSError::InvalidState("WasmMlsClient not enrolled".into()))?;
            let signer: SignatureKeyPair = serde_json::from_slice(&signer_raw)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let auth_gen = backend
                .get_account_meta("auth_generation")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            let overlay = KvWriteOverlay::new(backend);
            let (ggi, gch, ctag, snap) = {
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
                signer
                    .store(provider.storage())
                    .map_err(|e| MLSError::Internal(format!("store signer: {e:?}")))?;
                let create_cfg =
                    catbird_mls::client::apply_partridge_leaf_ext_to_group_config_builder(
                        MlsGroupCreateConfig::builder().ciphersuite(CIPHERSUITE),
                        self.own_partridge_floor()?.as_ref(),
                    )?
                    .lifetime(Lifetime::init(
                        now_s.saturating_sub(60),
                        now_s + 29 * 86_400,
                    ))
                    .use_ratchet_tree_extension(true)
                    .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
                    .padding_size(catbird_mls::messaging::receive::LIVE_MLS_PADDING_SIZE)
                    .max_past_epochs(5)
                    .sender_ratchet_configuration(
                        catbird_mls::GroupConfig::default().sender_ratchet_configuration(),
                    )
                    .build();
                let mut group = MlsGroup::new_with_group_id(
                    &provider,
                    &signer,
                    &create_cfg,
                    GroupId::from_slice(&group_id_bytes),
                    CredentialWithKey {
                        credential: BasicCredential::new(
                            format!("{}#{}", self.account_did, canonical_dev_id).into_bytes(),
                        )
                        .into(),
                        signature_key: signer.public().into(),
                    },
                )
                .map_err(|e| MLSError::Cryptography(format!("create PQ 0x0010 group: {e:?}")))?;

                let ggi = group
                    .export_group_info(provider.crypto(), &signer, true)
                    .map_err(|e| MLSError::Cryptography(format!("export_group_info: {e:?}")))?
                    .tls_serialize_detached()
                    .map_err(|e| MLSError::Internal(format!("serialize ggi: {e:?}")))?;
                let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
                let meta_key = derive_metadata_key_from_group(
                    &mut group,
                    provider.crypto(),
                    provider.storage(),
                    &group_id_bytes,
                    0,
                )
                .map_err(|e| MLSError::Cryptography(format!("derive metadata key: {e}")))?;
                let snap = if let Some(ref binding) = workspace_binding {
                    let mut meta_v1 = GroupMetadataV1::new(&title_str, &desc_str);
                    meta_v1.workspace_binding = Some(binding.clone());
                    let nonce: [u8; 12] = random_array()?;
                    chat_wire::build_encrypted_metadata_snapshot_json_for_metadata(
                        &meta_key,
                        &group_id_bytes,
                        convo_uuid,
                        0,
                        0,
                        &gch,
                        &ctag,
                        &transition_id,
                        1,
                        1,
                        &self.account_did,
                        canonical_dev_id,
                        auth_gen,
                        signer.public(),
                        &meta_v1,
                        nonce,
                    )?
                } else {
                    chat_wire::build_encrypted_metadata_snapshot_json(
                        &meta_key,
                        &group_id_bytes,
                        convo_uuid,
                        0,
                        0,
                        &gch,
                        &ctag,
                        &transition_id,
                        1,
                        1,
                        &self.account_did,
                        canonical_dev_id,
                        auth_gen,
                        signer.public(),
                        &title_str,
                        &desc_str,
                        None,
                    )?
                };
                (ggi, gch, ctag, snap)
            };
            (signer, auth_gen, ggi, gch, ctag, snap, overlay.into_batch())
        };

        let mut participants = vec![json!({
            "userDid": self.account_did,
            "status": "active",
            "role": "admin"
        })];
        for peer in peers {
            participants.push(json!({
                "userDid": peer,
                "status": "pending",
                "role": "member",
                "invitationProvenance": {
                    "invitationTransitionId": transition_id,
                    "invitedByDid": self.account_did,
                    "invitedByDeviceId": canonical_dev_id,
                }
            }));
        }
        participants.sort_by(|a, b| {
            a["userDid"]
                .as_str()
                .unwrap_or("")
                .cmp(b["userDid"].as_str().unwrap_or(""))
        });

        let next_coords = json!({
            "conversationId": canonical_convo_id,
            "generation": 0,
            "stateVersion": 0,
            "groupId": { "$bytes": STANDARD.encode(&group_id_bytes) },
            "epoch": 0,
            "groupContextHash": { "$bytes": STANDARD.encode(gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
            "lifecycle": "active",
        });
        let mut create_body = json!({
            "$type": "blue.catbird.chat.defs#creationBody",
            "signatureDomain": "CATBIRD-CHAT-CREATE\0",
            "conversationId": canonical_convo_id,
            "conversationKind": conversation_kind,
            "transitionId": transition_id,
            "idempotencyKey": transition_id,
            "actorDid": self.account_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_gen,
            "absence": true,
            "next": next_coords,
            "manifest": {
                "participants": participants,
                "actorLeaf": {
                    "userDid": self.account_did,
                    "deviceId": canonical_dev_id,
                    "leafOrigin": "genesis",
                }
            },
            "genesisGroupInfo": {
                "framing": "mlsMessage",
                "contentType": "groupInfo",
                "bytes": { "$bytes": STANDARD.encode(&ggi_bytes) },
                "sha256": STANDARD.encode(Sha256::digest(&ggi_bytes)),
            },
            "metadataSnapshot": meta_snap_json,
            "signedAt": chat_wire::now_rfc3339_millis(),
        });
        if conversation_kind == "channel" {
            if let Some(ref wb) = workspace_binding {
                if self.is_od1c_enforcement_enabled_impl()? {
                    create_body["workspaceBinding"] =
                        catbird_mls::workspaces::workspace_binding_to_wire_json(wb)?;
                }
            }
        }
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.account_did,
            canonical_dev_id,
            Some(auth_gen),
            CanonicalOperation::CreateConversation,
            &create_body,
            &signer,
        )?;
        let request = prepared.body.unwrap_or_default();
        let request_value: Value = serde_json::from_slice(&request)?;
        let signed_at = request_value["signedRequest"]["body"]["signedAt"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let pending = chat_wire::PendingGroupCreation {
            version: chat_wire::GROUP_CREATION_JOURNAL_VERSION,
            conversation_id: canonical_convo_id.to_string(),
            journal_id: transition_id.clone(),
            sequencer_did: sequencer_did.to_string(),
            group_id: group_id_bytes,
            signer_public_key: signer.public().to_vec(),
            attempts: vec![chat_wire::PendingGroupCreationAttempt {
                operation_id: transition_id,
                signed_at,
                request,
                expired_confirmed: false,
            }],
            kv_batch,
            title,
            description,
            new_signer_json: None,
            created_at_ms: ts,
            retry_at_ms: 0,
            retry_count: 0,
            retry_code: None,
            rate_limited_until_ms: None,
            last_server_refusal: None,
            conversation_kind: Some(conversation_kind.to_string()),
            workspace_binding,
        };
        db.write_tx(|tx| put_group_creation(tx, &pending).map(|_| ()))?;
        self.resume_pending_group_creation(session_token, canonical_convo_id)
            .await?
            .ok_or_else(|| MLSError::Internal("group creation journal disappeared".into()))
    }

    /// Replay one exact creation and atomically adopt the journaled genesis state. An envelope
    /// that aged out is re-signed by the settle step and submitted once more right away.
    async fn resume_pending_group_creation(
        &self,
        session_token: &str,
        conversation_id: &str,
    ) -> Result<Option<ConversationRow>, MLSError> {
        match self
            .resume_pending_group_creation_attempt(session_token, conversation_id)
            .await
        {
            Err(MLSError::GroupCreationPending {
                last_error_code, ..
            }) if last_error_code == GROUP_CREATION_RESIGNED => {
                self.resume_pending_group_creation_attempt(session_token, conversation_id)
                    .await
            }
            other => other,
        }
    }

    async fn resume_pending_group_creation_attempt(
        &self,
        session_token: &str,
        conversation_id: &str,
    ) -> Result<Option<ConversationRow>, MLSError> {
        let db = self.require_db_mls()?;
        let Some((journal_id, raw)) =
            group_creation_for_conversation(db.backend(), conversation_id)?
        else {
            return Ok(None);
        };
        let key = group_creation_key(&journal_id);
        let pending: chat_wire::PendingGroupCreation = serde_json::from_str(&raw)
            .map_err(|e| MLSError::Internal(format!("parse group creation journal: {e}")))?;
        if pending.version != chat_wire::GROUP_CREATION_JOURNAL_VERSION
            || pending.conversation_id != conversation_id
            || pending.journal_id != journal_id
        {
            return Err(MLSError::InvalidState(
                "unsupported or mismatched group creation journal".into(),
            ));
        }
        // Inside its backoff window a retained creation answers without touching the network.
        if pending.retry_is_deferred_at(now_ms()) {
            return Err(pending_group_creation_error(&pending));
        }
        let attempt = pending.attempts.last().ok_or_else(|| {
            MLSError::InvalidState("group creation journal has no attempts".into())
        })?;

        let submitted: Value = serde_json::from_slice(&attempt.request)
            .map_err(|e| MLSError::Internal(format!("parse group creation request: {e}")))?;
        let (verified_body, _) = chat_wire::verify_signed_mutation_body_and_digest(
            &submitted["signedRequest"],
            SignedMutationKind::Creation,
            &pending.signer_public_key,
        )?;
        let signed_next = chat_wire::canonicalize_wire_coordinate(&verified_body["next"], None)?;
        if verified_body["conversationId"] != pending.conversation_id
            || verified_body["transitionId"] != attempt.operation_id
            || verified_body["idempotencyKey"] != attempt.operation_id
            || verified_body["signedAt"] != attempt.signed_at
            || verified_body["actorDid"] != self.account_did
            || chat_wire::json_bytes(&signed_next["groupId"])? != pending.group_id
        {
            return Err(MLSError::Cryptography(
                "group creation journal does not match its signed request".into(),
            ));
        }

        let answer = match self
            .submit_prepared_signed_chat_op_for_authority(
                session_token,
                CanonicalOperation::CreateConversation,
                "blue.catbird.chat.createConversation",
                attempt.request.clone(),
                &pending.signer_public_key,
                Some(&pending.sequencer_did),
            )
            .await
        {
            Ok(answer) => answer,
            Err(error) => {
                // Not "any terminal 4xx deletes": an aged-out envelope is re-signed, exists
                // evidence is kept, and everything retained backs off (`chat_wire` policy).
                return Err(self
                    .settle_refused_group_creation(
                        session_token,
                        &raw,
                        pending,
                        &verified_body,
                        error,
                    )
                    .await);
            }
        };
        let server_seq = answer["result"]["entry"]["seq"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("creation answer missing entry seq".into()))?;
        if server_seq != 1 {
            return Err(MLSError::Cryptography(format!(
                "own creation answer: seq {server_seq} is not the first entry"
            )));
        }

        let roster =
            chat_wire::roster_from_participants(&verified_body["manifest"]["participants"])?;
        let generation = signed_next["generation"].as_i64().unwrap_or_default();
        let epoch = signed_next["epoch"].as_i64().unwrap_or_default();
        let coords = serde_json::to_string(&signed_next)?;
        let snapshot = serde_json::to_string(&verified_body["metadataSnapshot"])?;
        let title_str = pending.title.clone().unwrap_or_default();
        let description_str = pending.description.clone().unwrap_or_default();
        let ts = pending.created_at_ms;
        let conversation = db.write_tx(|tx| {
            if tx.get_account_meta(&key)?.as_deref() != Some(raw.as_str()) {
                if let Some(conversation) = tx.get_conversation(conversation_id)? {
                    return Ok(conversation);
                }
                return Err(MLSError::InvalidState(
                    "GroupCreationOwnershipChanged".into(),
                ));
            }
            pending.kv_batch.apply(tx)?;
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&pending.group_id))
                .map_err(|e| MLSError::Internal(format!("load journaled genesis group: {e:?}")))?
                .ok_or_else(|| MLSError::group_not_found(conversation_id))?;
            chat_wire::require_coordinate_names_group(&signed_next, &group, &provider)?;
            if pending.title.is_some()
                || pending.description.is_some()
                || pending.workspace_binding.is_some()
            {
                let metadata = GroupMetadataV1 {
                    version: 1,
                    title: title_str.clone(),
                    description: description_str.clone(),
                    avatar_blob_locator: None,
                    avatar_content_type: None,
                    space_avatar: None,
                    workspace_binding: pending.workspace_binding.clone(),
                    extra: Default::default(),
                };
                tx.upsert_group_metadata(&chat_wire::group_metadata_row_from_v1(
                    conversation_id,
                    1,
                    0,
                    &metadata,
                    ts,
                )?)?;
            }
            let row = ConversationRow {
                conversation_id: conversation_id.to_string(),
                group_id: pending.group_id.clone(),
                generation,
                epoch,
                last_seq: server_seq,
                sequencer_did: pending.sequencer_did.clone(),
                space_uri: Some(crate::wasm_client::conversation_space_uri(
                    &pending.sequencer_did,
                    conversation_id,
                    generation,
                )),
                title: pending.title.clone(),
                unread_count: 0,
                updated_at_ms: ts,
            };
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(
                &format!("conversation_coords:{conversation_id}"),
                &coords,
                ts,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{conversation_id}"),
                &snapshot,
                ts,
            )?;
            let created_kind = verified_body["conversationKind"]
                .as_str()
                .filter(|k| matches!(*k, "direct" | "group" | "channel"))
                .unwrap_or("group");
            tx.put_account_meta(
                &crate::security_policy::conversation_kind_key(conversation_id),
                created_kind,
                ts,
            )?;
            if created_kind == "channel" || pending.workspace_binding.is_some() {
                crate::wasm_client_sync::record_roster_roles_in_timeline(
                    tx,
                    conversation_id,
                    server_seq,
                    &roster,
                    ts,
                )?;
            }
            if let Some(ref binding) = pending.workspace_binding {
                crate::wasm_client_sync::record_post_policy_in_timeline(
                    tx,
                    conversation_id,
                    server_seq,
                    binding.post_policy,
                    ts,
                )?;
                if verified_body.get("workspaceBinding").is_some() {
                    if let Ok(binding_str) = serde_json::to_string(binding) {
                        tx.put_account_meta(
                            &catbird_mls::workspaces::channel_workspace_binding_meta_key(
                                conversation_id,
                            ),
                            &binding_str,
                            ts,
                        )?;
                        tx.put_account_meta(
                            &catbird_mls::workspaces::channel_od1c_enabled_meta_key(
                                conversation_id,
                            ),
                            "true",
                            ts,
                        )?;
                    }
                }
            }
            if created_kind == "channel" {
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
                if let Ok(Some(group)) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&pending.group_id))
                {
                    crate::wasm_channel_archive::init_channel_genesis_era_tx(
                        tx,
                        &group,
                        &provider,
                        conversation_id,
                        generation.max(0) as u64,
                        pending
                            .workspace_binding
                            .as_ref()
                            .map(catbird_mls::client::channel_archive::ChannelHistoryVisibilityDto::from_binding),
                        &self.account_did,
                        ts,
                    )?;
                }
            }
            store_roster(tx, conversation_id, &roster, ts)?;
            remove_group_creation_operation(tx, &journal_id)?;
            Ok(row)
        })?;
        Ok(Some(conversation))
    }

    /// Complete every indexed creation before inventory can request leaf recovery for it.
    ///
    /// Each creation is isolated: one that is retained (backing off) is skipped quietly, and any
    /// other failure, including an abandoned creation (`GroupCreationRejected`, reported once),
    /// joins `failures` while the rest of sync still runs.
    pub(crate) async fn complete_pending_group_creations(
        &self,
        session_token: &str,
        failures: &mut Vec<ConversationSyncFailure>,
    ) -> Result<u32, MLSError> {
        let db = self.require_db_mls()?;
        let operation_ids = group_creation_operation_ids(db.backend())?;
        let mut completed = 0u32;
        for operation_id in operation_ids {
            let key = group_creation_key(&operation_id);
            let Some(raw) = db.backend().get_account_meta(&key)? else {
                db.write_tx(|tx| remove_group_creation_operation(tx, &operation_id))?;
                continue;
            };
            let conversation_id =
                match serde_json::from_str::<chat_wire::PendingGroupCreation>(&raw) {
                    Ok(pending) => pending.conversation_id,
                    Err(e) => {
                        failures.push(ConversationSyncFailure {
                            conversation_id: operation_id,
                            error: Box::new(MLSError::Internal(format!(
                                "parse group creation journal: {e}"
                            ))),
                        });
                        continue;
                    }
                };
            match self
                .resume_pending_group_creation(session_token, &conversation_id)
                .await
            {
                Ok(Some(_)) => completed = completed.saturating_add(1),
                Ok(None) => {}
                Err(MLSError::GroupCreationPending {
                    retry_at_ms,
                    last_error_code,
                    ..
                }) => tracing::debug!(
                    %conversation_id,
                    retry_at_ms,
                    %last_error_code,
                    "pending group creation retained"
                ),
                Err(error) => failures.push(ConversationSyncFailure {
                    conversation_id,
                    error: Box::new(error),
                }),
            }
        }
        Ok(completed)
    }

    pub(crate) async fn add_group_members_impl(
        &self,
        conversation_id: &str,
        member_dids: Vec<String>,
    ) -> Result<ConversationRow, MLSError> {
        let mut peer_set = BTreeSet::new();
        for raw_did in member_dids {
            let trimmed = raw_did.trim();
            if !trimmed.is_empty() {
                let norm = normalize_account_did(trimmed)?;
                if norm != self.account_did {
                    peer_set.insert(norm);
                }
            }
        }
        let peers: Vec<String> = peer_set.into_iter().collect();
        uuid_v4(conversation_id, "conversationId")?;
        if peers.is_empty() {
            return Err(MLSError::invalid_input(
                "memberDids must name another account",
            ));
        }
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let db = self.require_db_mls()?;
        let existing = db
            .backend()
            .get_conversation(conversation_id)?
            .ok_or_else(|| MLSError::group_not_found(format!("missing {conversation_id}")))?;
        let _ = self
            .verify_peer_device_keys_batch(&session_token, peers.iter().cloned())
            .await?;
        let prior_coords = self.load_or_build_conversation_coords(conversation_id)?;
        let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let mut next_coords = prior_coords.clone();
        next_coords["stateVersion"] = json!(prior_sv + 1);
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let transition_id = uuid::Uuid::new_v4().to_string();
        let changes: Vec<Value> = peers
            .iter()
            .map(|peer| {
                json!({
                    "$type": "blue.catbird.chat.defs#addParticipant",
                    "userDid": peer,
                    "role": "member",
                    "status": "pending",
                    "invitationProvenance": {
                        "invitationTransitionId": transition_id,
                        "invitedByDid": self.account_did,
                        "invitedByDeviceId": canonical_dev_id,
                    }
                })
            })
            .collect();
        let policy_body = json!({
            "$type": "blue.catbird.chat.defs#policyTransitionBody",
            "signatureDomain": "CATBIRD-CHAT-POLICY\0",
            "transitionId": transition_id,
            "idempotencyKey": transition_id,
            "actorDid": self.account_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_gen,
            "prior": prior_coords,
            "next": next_coords,
            "participantChanges": changes,
            "signedAt": chat_wire::now_rfc3339_millis(),
        });
        // Verified as the transition signed here: its signed `next` is the new state.
        let answer = self
            .submit_signed_chat_op(
                &session_token,
                &canonical_dev_id,
                Some(auth_gen),
                CanonicalOperation::SubmitTransition,
                &policy_body,
                &signer,
            )
            .await?;
        let policy_seq = answer["entry"]["seq"].as_i64().unwrap_or_default();
        let coords_str =
            serde_json::to_string(&next_coords).map_err(|e| MLSError::Internal(e.to_string()))?;
        let ts = now_ms();
        let updated = db.write_tx(|tx| {
            let mut row = tx.get_conversation(conversation_id)?.unwrap_or(existing);
            row.updated_at_ms = ts;
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(
                &format!("conversation_coords:{conversation_id}"),
                &coords_str,
                ts,
            )?;
            // The verified answer applies the policy: its echo then moves only the cursor.
            apply_verified_roster_effects(
                tx,
                conversation_id,
                SignedMutationKind::PolicyTransition,
                &policy_body,
                ts,
            )?;
            let removed_dids =
                chat_wire::removed_participants(SignedMutationKind::PolicyTransition, &policy_body);
            record_invite_link_removals(tx, conversation_id, &removed_dids, policy_seq, ts)?;
            crate::wasm_client_sync::record_removed_dids_in_timeline(
                tx,
                conversation_id,
                policy_seq,
                &removed_dids,
                ts,
            )?;
            if let Some(updated_roster) =
                crate::wasm_client_sync::stored_roster(tx, conversation_id)?
            {
                let is_channel = tx
                    .get_account_meta(&crate::security_policy::conversation_kind_key(
                        conversation_id,
                    ))?
                    .is_some_and(|k| k == "channel");
                if is_channel
                    || tx
                        .get_account_meta(&catbird_mls::workspaces::channel_role_timeline_key(
                            conversation_id,
                        ))?
                        .is_some()
                {
                    crate::wasm_client_sync::record_roster_roles_in_timeline(
                        tx,
                        conversation_id,
                        policy_seq,
                        &updated_roster,
                        ts,
                    )?;
                }
            }
            Ok(row)
        })?;
        let _ = self
            .fulfill_leaf_recovery(
                &session_token,
                &canonical_dev_id,
                &signer,
                auth_gen,
                conversation_id,
            )
            .await;
        Ok(db
            .backend()
            .get_conversation(conversation_id)?
            .unwrap_or(updated))
    }

    pub(crate) async fn send_message_impl(
        &self,
        conversation_id: &str,
        message_id: &str,
        text: &str,
    ) -> Result<MessageRow, MLSError> {
        let (display_json, frame_json) = canonical_labyrinth_frame_for_text(text);
        self.send_canonical_frame_impl(conversation_id, message_id, display_json, frame_json)
            .await
    }

    pub(crate) async fn send_reaction_impl(
        &self,
        conversation_id: &str,
        message_id: &str,
        target_message_id: &str,
        emoji: &str,
        action: &str,
    ) -> Result<MessageRow, MLSError> {
        let _ = uuid_v4(conversation_id, "conversationId")?;
        let _ = uuid_v4(message_id, "messageId")?;
        let (display_json, frame_json) =
            canonical_reaction_frame(target_message_id, emoji, action)?;
        self.send_canonical_frame_impl(conversation_id, message_id, display_json, frame_json)
            .await
    }

    fn resolve_mutation_target(
        &self,
        conversation_id: &str,
        target_message_id: &str,
        target_seq: Option<u64>,
    ) -> Result<(String, u64), MLSError> {
        let convo_uuid = uuid_v4(conversation_id, "conversationId")?;
        let cid = convo_uuid.hyphenated().to_string();
        let target_uuid = crate::interaction_wire::parse_target_message_uuid(target_message_id)
            .map_err(|e| MLSError::invalid_input(e.to_string()))?;
        let canonical_target_id = target_uuid.hyphenated().to_string();
        if let Some(seq) = target_seq {
            crate::interaction_wire::validate_target_seq(Some(seq))
                .map_err(|e| MLSError::invalid_input(e.to_string()))?;
        }
        let db = self.require_db_mls()?;
        let target_row = db
            .backend()
            .get_message(&canonical_target_id)?
            .ok_or_else(|| {
                MLSError::invalid_input(
                    crate::interaction_wire::InteractionFrameError::UnavailableTarget(format!(
                        "target message {canonical_target_id} not found locally"
                    ))
                    .to_string(),
                )
            })?;
        if !target_row.conversation_id.eq_ignore_ascii_case(&cid) {
            return Err(MLSError::invalid_input(
                crate::interaction_wire::InteractionFrameError::UnavailableTarget(
                    "target message belongs to a different conversation".to_string(),
                )
                .to_string(),
            ));
        }
        if !crate::interaction_wire::is_original_message_body(&target_row.plaintext_json) {
            return Err(MLSError::invalid_input(
                crate::interaction_wire::InteractionFrameError::UnavailableTarget(
                    "target row is not an original message body".to_string(),
                )
                .to_string(),
            ));
        }
        let resolved_seq =
            crate::interaction_wire::validate_target_seq(u64::try_from(target_row.seq).ok())
                .map_err(|e| {
                    MLSError::invalid_input(
                        crate::interaction_wire::InteractionFrameError::UnavailableTarget(format!(
                            "original message has invalid seq: {e}"
                        ))
                        .to_string(),
                    )
                })?;
        if let Some(caller_seq) = target_seq {
            if caller_seq != resolved_seq {
                return Err(MLSError::invalid_input(
                    crate::interaction_wire::InteractionFrameError::UnavailableTarget(format!(
                        "targetSeq {caller_seq} does not match original message seq {resolved_seq}"
                    ))
                    .to_string(),
                ));
            }
        }
        Ok((canonical_target_id, resolved_seq))
    }

    pub(crate) async fn send_edit_impl(
        &self,
        conversation_id: &str,
        message_id: &str,
        target_message_id: &str,
        target_seq: Option<u64>,
        replacement_text: &str,
    ) -> Result<MessageRow, MLSError> {
        let _ = uuid_v4(conversation_id, "conversationId")?;
        let _ = uuid_v4(message_id, "messageId")?;
        let (resolved_target_id, resolved_seq) =
            self.resolve_mutation_target(conversation_id, target_message_id, target_seq)?;
        let (display_json, frame_json) =
            canonical_edit_frame(&resolved_target_id, Some(resolved_seq), replacement_text)?;
        self.send_canonical_frame_impl(conversation_id, message_id, display_json, frame_json)
            .await
    }

    pub(crate) async fn send_tombstone_impl(
        &self,
        conversation_id: &str,
        message_id: &str,
        target_message_id: &str,
        target_seq: Option<u64>,
    ) -> Result<MessageRow, MLSError> {
        let _ = uuid_v4(conversation_id, "conversationId")?;
        let _ = uuid_v4(message_id, "messageId")?;
        let (resolved_target_id, resolved_seq) =
            self.resolve_mutation_target(conversation_id, target_message_id, target_seq)?;
        let (display_json, frame_json) =
            canonical_tombstone_frame(&resolved_target_id, Some(resolved_seq))?;
        self.send_canonical_frame_impl(conversation_id, message_id, display_json, frame_json)
            .await
    }

    pub(crate) fn delete_local_message_impl(
        &self,
        conversation_id: &str,
        message_id: &str,
    ) -> Result<(), MLSError> {
        let convo_uuid = uuid_v4(conversation_id, "conversationId")?;
        let cid = convo_uuid.hyphenated().to_string();
        let message_uuid = crate::interaction_wire::parse_target_message_uuid(message_id)
            .map_err(|e| MLSError::invalid_input(e.to_string()))?;
        let canonical_mid = message_uuid.hyphenated().to_string();
        let db = self.require_db_mls()?;
        let marker_key = crate::interaction_wire::local_deleted_message_key(&cid, &canonical_mid);
        let ts = now_ms();
        db.write_tx(|tx| {
            tx.delete_message(&cid, &canonical_mid)?;
            tx.put_account_meta(&marker_key, "1", ts)?;
            Ok(())
        })
    }

    /// Publish an ephemeral signed typing indicator (`blue.catbird.chat.publishTyping`,
    /// `signedClearEphemeral1` profile). Never writes to the message timeline or Labyrinth
    /// history backup queue, and performs all network I/O outside any SQLite transaction.
    pub(crate) async fn send_typing_impl(
        &self,
        conversation_id: &str,
        is_typing: bool,
    ) -> Result<(), MLSError> {
        let convo_uuid = uuid_v4(conversation_id, "conversationId")?;
        let cid = convo_uuid.hyphenated().to_string();
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        if self.is_conversation_closed(&cid)? {
            return Err(MLSError::InvalidState("conversation is closed".into()));
        }
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let coords = self.load_or_build_conversation_coords(&cid)?;
        let typing_id = uuid::Uuid::new_v4().to_string();
        let key_id = derive_key_id(signer.public());
        let signed_at = chat_wire::now_rfc3339_millis();
        let typing_body =
            crate::interaction_wire::build_typing_body(crate::interaction_wire::TypingBodyParams {
                typing_id: &typing_id,
                actor_did: &self.account_did,
                actor_device_id: &canonical_dev_id,
                key_id: &key_id,
                auth_generation: auth_gen,
                coordinates: coords,
                is_typing,
                signed_at: &signed_at,
            });
        let _ = self
            .submit_signed_chat_op(
                &session_token,
                &canonical_dev_id,
                Some(auth_gen),
                CanonicalOperation::PublishTyping,
                &typing_body,
                &signer,
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn send_media_attachment_message_impl(
        &self,
        req: MediaAttachmentRequest<'_>,
    ) -> Result<MessageRow, MLSError> {
        let MediaAttachmentRequest {
            conversation_id,
            message_id,
            text,
            uploaded,
            width,
            height,
            alt_text,
            duration_ms,
            waveform,
            transcript,
            reply,
        } = req;
        let _ = uuid_v4(conversation_id, "conversationId")?;
        let _ = uuid_v4(message_id, "messageId")?;
        let sha256_hex = hex::encode(&uploaded.ciphertext_sha256);
        let is_audio = duration_ms.is_some()
            || waveform.is_some()
            || transcript.is_some()
            || uploaded
                .mime_type
                .trim()
                .to_ascii_lowercase()
                .starts_with("audio/");
        let embed = if is_audio {
            let canonical_mime = crate::security_policy::validate_audio_mime(&uploaded.mime_type)
                .map_err(MLSError::invalid_input)?;
            MLSEmbedData::audio(MLSAudioEmbed {
                blob_id: uploaded.locator.clone(),
                key: uploaded.symmetric_key.clone(),
                iv: uploaded.iv.clone(),
                sha256: sha256_hex,
                content_type: canonical_mime,
                size: uploaded.ciphertext_size,
                duration_ms: duration_ms.unwrap_or(1_000),
                waveform: waveform.unwrap_or_default(),
                transcript,
            })
            .map_err(|e| MLSError::Internal(format!("build MLSAudioEmbed: {e}")))?
        } else {
            let canonical_mime =
                crate::security_policy::validate_raster_image_mime(&uploaded.mime_type)
                    .map_err(MLSError::invalid_input)?;
            MLSEmbedData::image(MLSImageEmbed {
                blob_id: uploaded.locator.clone(),
                key: uploaded.symmetric_key.clone(),
                iv: uploaded.iv.clone(),
                sha256: sha256_hex,
                content_type: canonical_mime.to_owned(),
                size: uploaded.ciphertext_size as usize,
                width: width.unwrap_or(0),
                height: height.unwrap_or(0),
                alt_text,
                blurhash: None,
            })
            .map_err(|e| MLSError::Internal(format!("build MLSImageEmbed: {e}")))?
        };
        let payload = MLSMessagePayload::text_with_embed(text, embed);
        let mut payload_val = serde_json::to_value(&payload)
            .map_err(|e| MLSError::Internal(format!("serialize media payload: {e}")))?;
        crate::interaction_wire::attach_optional_reply(&mut payload_val, reply.as_ref())
            .map_err(MLSError::invalid_input)?;
        let display_json = serde_json::to_string(&payload_val)
            .map_err(|e| MLSError::Internal(format!("serialize media payload: {e}")))?;
        let frame_json = chat_wire::canonical_labyrinth_frame_json(&display_json);
        self.send_canonical_frame_impl(conversation_id, message_id, display_json, frame_json)
            .await
    }

    pub(crate) async fn send_canonical_frame_impl(
        &self,
        conversation_id: &str,
        message_id: &str,
        display_json: String,
        frame_json: String,
    ) -> Result<MessageRow, MLSError> {
        let convo_uuid = uuid_v4(conversation_id, "conversationId")?;
        let msg_uuid = uuid_v4(message_id, "messageId")?;
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        if self.is_auto_labyrinth_flush_enabled()? {
            let needed_bytes = frame_json.len().saturating_add(512);
            if let Ok((q_items, q_bytes)) = self.require_db_mls()?.backend().labyrinth_queue_usage()
            {
                if crate::security_policy::check_outbound_archive_queue_capacity(
                    q_items,
                    q_bytes,
                    needed_bytes,
                )
                .is_err()
                {
                    let convo_cid = convo_uuid.hyphenated().to_string();
                    let _ = self.flush_labyrinth_queue_impl(Some(&convo_cid)).await;
                    if let Ok((q_items, q_bytes)) =
                        self.require_db_mls()?.backend().labyrinth_queue_usage()
                    {
                        if crate::security_policy::check_outbound_archive_queue_capacity(
                            q_items,
                            q_bytes,
                            needed_bytes,
                        )
                        .is_err()
                        {
                            let _ = self.flush_labyrinth_queue_impl(None).await;
                        }
                    }
                }
            }
        }
        let canonical_msg_id = msg_uuid.hyphenated().to_string();
        let reserve = || {
            self.reserve_application_send(
                convo_uuid,
                msg_uuid,
                &canonical_dev_id,
                &display_json,
                &frame_json,
            )
        };
        // A definitive refusal retires these exact bytes. `StaleSend` also proves that this
        // counter is covered by the sequencer's accepted watermark.
        let journal_key = pending_send_key(&convo_uuid.hyphenated().to_string(), &canonical_msg_id);
        let discard_refused = |pending: &PendingApplicationSend,
                               stale_send: bool|
         -> Result<(), MLSError> {
            self.require_db_mls()?.write_tx(|tx| {
                if stale_send {
                    let send_counter = pending.body["sendCounter"].as_u64().ok_or_else(|| {
                        MLSError::Internal("send journal missing valid sendCounter".into())
                    })?;
                    let counter_key = chat_wire::send_counter_key(&pending.archive.conversation_id);
                    let confirmed = chat_wire::confirmed_send_counter(
                        tx.get_account_meta(&counter_key)?.as_deref(),
                        send_counter,
                    )?;
                    tx.put_account_meta(&counter_key, &confirmed.to_string(), now_ms())?;
                }
                tx.delete_account_meta(&journal_key)
            })
        };

        let (mut signer, mut auth_gen, mut pending) = reserve()?;
        let resp_val = match self
            .submit_application_send(
                &session_token,
                &canonical_dev_id,
                &signer,
                auth_gen,
                &pending,
            )
            .await
        {
            Err(error) if chat_wire::is_stale_send(&error) => {
                discard_refused(&pending, true)?;
                (signer, auth_gen, pending) = reserve()?;
                match self
                    .submit_application_send(
                        &session_token,
                        &canonical_dev_id,
                        &signer,
                        auth_gen,
                        &pending,
                    )
                    .await
                {
                    Err(error) if chat_wire::is_stale_send(&error) => {
                        discard_refused(&pending, true)?;
                        return Err(error);
                    }
                    Err(error) => {
                        if is_terminal_refusal(&error) {
                            discard_refused(&pending, false)?;
                        }
                        return Err(error);
                    }
                    Ok(response) => response,
                }
            }
            Err(error) => {
                if is_terminal_refusal(&error) {
                    discard_refused(&pending, false)?;
                }
                return Err(error);
            }
            Ok(response) => response,
        };

        // Mandatory `I13` ES256 `sequencerReceipt`, verified under the method its `kid` names.
        let receipt_val = resp_val
            .get("sequencerReceipt")
            .or_else(|| {
                resp_val
                    .get("entry")
                    .and_then(|e| e.get("sequencerReceipt"))
            })
            .filter(|v| !v.is_null())
            .ok_or_else(|| {
                MLSError::Cryptography(
                    "sendMessage response missing mandatory sequencerReceipt (I13)".into(),
                )
            })?;
        let sec1_key = self
            .receipt_key_for(&session_token, &pending.archive.sequencer_did, receipt_val)
            .await?;
        let expected_entry_id = resp_val
            .pointer("/entry/entryId")
            .and_then(|v| v.as_str())
            .unwrap_or(&canonical_msg_id);
        let acknowledged_seq = resp_val
            .get("acknowledgedSeq")
            .and_then(Value::as_i64)
            .filter(|s| *s >= 1);
        let (final_row, gap_convo_opt) = self.finish_application_send(
            pending,
            receipt_val,
            expected_entry_id,
            &sec1_key,
            None,
            acknowledged_seq,
        )?;

        if let Some(gap_convo) = gap_convo_opt {
            let _ = self
                .sync_conversation_entries(&session_token, &canonical_dev_id, &signer, &gap_convo)
                .await;
        }

        Ok(final_row)
    }

    /// POST one journaled send (`I6`: strictly outside `write_tx`). `mls-ds` refuses an
    /// out-of-order send with protocol error `StaleSend`, surfaced as
    /// `MLSError::InvalidState("StaleSend")` whatever the HTTP status.
    ///
    /// When `convo.last_seq > acked_seq` (`WP-3`), attaches a signed `piggybackedEntryAck`
    /// (`"acknowledge"`) so replies acknowledge prior peer entries in **0 extra WAN RTTs**.
    async fn submit_application_send(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        pending: &PendingApplicationSend,
    ) -> Result<Value, MLSError> {
        let cid = pending.archive.conversation_id.as_str();
        let piggybacked_ack = self
            .clamp_ack_up_to_for_archive_durability(cid, i64::MAX, true)
            .ok()
            .flatten()
            .and_then(|(safe_seq, generation)| {
                let ack_bytes = chat_wire::build_acknowledge_entries_request(
                    cid,
                    generation,
                    canonical_dev_id,
                    auth_gen,
                    safe_seq,
                    signer,
                )
                .ok()?;
                serde_json::from_slice::<Value>(&ack_bytes).ok()
            });

        let send_fut = async {
            if let Some(ack_val) = piggybacked_ack {
                let prepared = chat_wire::sign_clean_chat_mutation(
                    &self.account_did,
                    canonical_dev_id,
                    Some(auth_gen),
                    CanonicalOperation::SendMessage,
                    &pending.body,
                    signer,
                )?;
                let nsid = prepared
                    .path
                    .strip_prefix("/xrpc/")
                    .unwrap_or(&prepared.path)
                    .to_string();
                let mut wire_val: Value =
                    serde_json::from_slice(&prepared.body.unwrap_or_default()).map_err(|e| {
                        MLSError::Internal(format!("parse prepared SendMessage JSON: {e}"))
                    })?;
                if let Some(obj) = wire_val.as_object_mut() {
                    obj.insert("acknowledge".to_string(), ack_val);
                }
                let wire_bytes = serde_json::to_vec(&wire_val).map_err(|e| {
                    MLSError::Internal(format!("serialize SendMessage + acknowledge: {e}"))
                })?;
                let res = self
                    .submit_prepared_signed_chat_op_for_authority(
                        session_token,
                        CanonicalOperation::SendMessage,
                        &nsid,
                        wire_bytes,
                        signer.public(),
                        None,
                    )
                    .await;
                match res {
                    Err(MLSError::Internal(ref msg))
                        if msg.contains("returned HTTP 400:")
                            && msg.contains("acknowledge")
                            && msg.contains("unknown field") =>
                    {
                        self.submit_signed_chat_op(
                            session_token,
                            canonical_dev_id,
                            Some(auth_gen),
                            CanonicalOperation::SendMessage,
                            &pending.body,
                            signer,
                        )
                        .await
                    }
                    other => other,
                }
            } else {
                self.submit_signed_chat_op(
                    session_token,
                    canonical_dev_id,
                    Some(auth_gen),
                    CanonicalOperation::SendMessage,
                    &pending.body,
                    signer,
                )
                .await
            }
        };

        send_fut.await.map_err(|error| match &error {
            // `ds_post_json` failure: "POST <nsid> returned HTTP <status>: <protocol error JSON>".
            MLSError::Internal(message)
                if message
                    .split_once(": ")
                    .and_then(|(_, body)| serde_json::from_str::<Value>(body).ok())
                    .is_some_and(|body| body["error"] == chat_wire::STALE_SEND) =>
            {
                MLSError::InvalidState(chat_wire::STALE_SEND.into())
            }
            _ => error,
        })
    }

    /// Reserve the sender generation, candidate `sendCounter` and send journal in one write
    /// transaction before HTTP. A lost response can still publish the ciphertext, so rolling the
    /// ratchet back would reuse its key and nonce. An existing journal stays byte-identical; the
    /// accepted-counter watermark changes only after verified sequencing.
    fn reserve_application_send(
        &self,
        convo_uuid: uuid::Uuid,
        msg_uuid: uuid::Uuid,
        canonical_dev_id: &str,
        display_json: &str,
        frame_json: &str,
    ) -> Result<(SignatureKeyPair, i64, PendingApplicationSend), MLSError> {
        let canonical_convo_id = convo_uuid.hyphenated().to_string();
        let canonical_msg_id = msg_uuid.hyphenated().to_string();
        let frame_nonce: [u8; 32] = random_array()?;
        let ts = now_ms();

        let prior_coords = self.load_or_build_conversation_coords(&canonical_convo_id)?;
        let generation = prior_coords["generation"].as_i64().unwrap_or(0);
        let state_version = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let epoch_u64 = prior_coords["epoch"].as_u64().unwrap_or(0);
        let gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;
        let journal_key = pending_send_key(&canonical_convo_id, &canonical_msg_id);

        self.require_db_mls()?.write_tx(|tx| {
            let convo = tx.get_conversation(&canonical_convo_id)?.ok_or_else(|| {
                MLSError::group_not_found(format!("missing {canonical_convo_id}"))
            })?;
            let signer_raw = tx
                .get_labyrinth_state("device_signer_json")?
                .ok_or_else(|| MLSError::InvalidState("WasmMlsClient not enrolled".into()))?;
            let signer: SignatureKeyPair = serde_json::from_slice(&signer_raw)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            if let Some(raw) = tx.get_account_meta(&journal_key)? {
                let pending: PendingApplicationSend = serde_json::from_str(&raw)
                    .map_err(|e| MLSError::Internal(format!("parse send journal: {e}")))?;
                if pending.archive.plaintext_json != display_json
                    || pending.archive.sender_device_id != canonical_dev_id
                {
                    return Err(MLSError::invalid_input(
                        "messageId already reserved for a different send",
                    ));
                }
                let auth_gen = pending.body["authGeneration"].as_i64().ok_or_else(|| {
                    MLSError::Internal("send journal missing authGeneration".into())
                })?;
                return Ok((signer, auth_gen, pending));
            }
            // Policy is sampled with the sender-generation reservation. The stamped frame is
            // journaled byte-for-byte, so a retry cannot silently loosen an earlier decision.
            let frame_json =
                wasm_archive_policy::stamp_outgoing(tx, &canonical_convo_id, frame_json)?;
            if !wasm_archive_policy::is_frame_no_backup(&frame_json)
                && wasm_archive_policy::current_enabled(tx, &canonical_convo_id)?
            {
                let (q_items, q_bytes) = tx.labyrinth_queue_usage()?;
                let estimated = display_json
                    .len()
                    .saturating_add(frame_json.len())
                    .saturating_add(1024);
                crate::security_policy::check_outbound_archive_queue_capacity(
                    q_items, q_bytes, estimated,
                )
                .map_err(|code| MLSError::InvalidState(code.into()))?;
            }
            let archive_commitment =
                PrivateMessageAadEnvelope::for_payload(&frame_nonce, frame_json.as_bytes())
                    .archive_commitment;
            let auth_gen = tx
                .get_account_meta("auth_generation")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            // The candidate after this device's last confirmed send. An uncertain attempt keeps
            // this exact journal; reservation itself must not burn the accepted-send watermark.
            let counter_key = chat_wire::send_counter_key(&canonical_convo_id);
            let send_counter =
                chat_wire::next_send_counter(tx.get_account_meta(&counter_key)?.as_deref())?;

            let sender_pk: [u8; 32] = signer.public().try_into().map_err(|_| {
                MLSError::Cryptography("signer public key is not 32 bytes".to_string())
            })?;
            let attestation_transcript =
                labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
                    &self.account_did,
                    canonical_dev_id,
                    &sender_pk,
                    &canonical_convo_id,
                    &canonical_msg_id,
                    &archive_commitment,
                );
            let original_sender_attestation = OriginalSenderArchiveAttestationEnvelope {
                sender_did: self.account_did.clone(),
                sender_device_id: canonical_dev_id.to_string(),
                sender_transport_public_key: signer.public().to_vec(),
                signature: signer.sign(&attestation_transcript).map_err(|error| {
                    MLSError::Cryptography(format!(
                        "sign original sender archive attestation: {error:?}"
                    ))
                })?,
            };
            original_sender_attestation.verify(
                &canonical_convo_id,
                &canonical_msg_id,
                &archive_commitment,
            )?;
            let inner_plaintext = PrivateMessagePlaintextEnvelope {
                frame_nonce,
                canonical_payload_bytes: frame_json.as_bytes().to_vec(),
                original_sender_attestation: Some(original_sender_attestation.clone()),
            }
            .to_padded_bytes()?;
            let aad_prior = chat_wire::build_aad_prior_coordinate(
                &convo_uuid,
                &convo.group_id,
                generation,
                state_version,
                epoch_u64 as i64,
                &gch,
                &ctag,
            );
            let aad_val = json!({
                "protocolVersion": "1",
                "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                "generation": generation,
                "messageId": STANDARD.encode(msg_uuid.as_bytes()),
                "prior": aad_prior,
                "archiveCommitment": { "$bytes": STANDARD.encode(archive_commitment) },
                "originalSenderAttestation": original_sender_attestation.to_aad_json(),
            });
            let aad_bytes = canonical_application_aad_bytes(&aad_val).map_err(|e| {
                MLSError::Cryptography(format!("canonical_application_aad_bytes: {e}"))
            })?;

            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let mut group =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    .ok_or_else(|| MLSError::group_not_found("missing MlsGroup"))?;
            group.set_aad(aad_bytes);
            let mls_out = group
                .create_message(&provider, &signer, &inner_plaintext)
                .map_err(|e| MLSError::Cryptography(format!("create_message: {e:?}")));
            group.set_aad(Vec::new());
            let ciphertext = mls_out?
                .tls_serialize_detached()
                .map_err(|e| MLSError::Internal(format!("serialize msg: {e:?}")))?;

            let body = json!({
                "$type": "blue.catbird.chat.defs#applicationSendBody",
                "signatureDomain": "CATBIRD-CHAT-MESSAGE\0",
                "messageId": canonical_msg_id,
                "actorDid": self.account_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_gen,
                "sendCounter": send_counter,
                "signedAt": chat_wire::now_rfc3339_millis(),
                "prior": prior_coords,
                "aad": aad_val,
                "applicationMessage": {
                    "framing": "mlsMessage",
                    "contentType": "privateMessageApplication",
                    "bytes": { "$bytes": STANDARD.encode(&ciphertext) },
                    "sha256": { "$bytes": STANDARD.encode(Sha256::digest(&ciphertext)) },
                },
                "blobBindings": [],
            });
            let pending = PendingApplicationSend {
                body,
                archive: QueuedLabyrinthArchivePayload {
                    version: 1,
                    message_id: canonical_msg_id.clone(),
                    conversation_id: canonical_convo_id.clone(),
                    group_id_hex: hex::encode(&convo.group_id),
                    epoch: group.epoch().as_u64() as i64,
                    expected_member_dids: member_root_dids(&group)?,
                    seq: 0,
                    sender_did: self.account_did.clone(),
                    sender_device_id: canonical_dev_id.to_string(),
                    sequencer_did: convo.sequencer_did,
                    space_uri: convo.space_uri,
                    plaintext_json: display_json.to_string(),
                    labyrinth_frame_json: frame_json,
                    mls_ciphertext_b64: STANDARD.encode(&ciphertext),
                    frame_nonce_b64: Some(STANDARD.encode(frame_nonce)),
                    sequencer_receipt_json: None,
                    original_sender_attestation_json: Some(
                        serde_json::to_string(&original_sender_attestation).map_err(|error| {
                            MLSError::Internal(format!(
                                "serialize original sender archive attestation: {error}"
                            ))
                        })?,
                    ),
                    created_at_ms: ts,
                },
            };
            let journal = serde_json::to_string(&pending)
                .map_err(|e| MLSError::Internal(format!("serialize send journal: {e}")))?;
            tx.put_account_meta(&journal_key, &journal, ts)?;
            Ok((signer, auth_gen, pending))
        })
    }

    /// Store a sequenced journaled send after verifying its `I13` receipt: the local row,
    /// archive evidence and Labyrinth outbox item land and the journal retires in one
    /// transaction. `ordered_seq` is the entry seq when sync recovers a send whose response was
    /// lost (own MLS ciphertext is not decryptable). Returns the conversation to gap-sync, if any.
    pub(crate) fn finish_application_send(
        &self,
        pending: PendingApplicationSend,
        receipt: &Value,
        entry_id: &str,
        receipt_key_sec1: &[u8],
        ordered_seq: Option<i64>,
        acknowledged_seq: Option<i64>,
    ) -> Result<(MessageRow, Option<ConversationRow>), MLSError> {
        let send_counter = pending.body["sendCounter"]
            .as_u64()
            .ok_or_else(|| MLSError::Internal("send journal missing valid sendCounter".into()))?;
        let mut queued = pending.archive;
        let group_id = hex::decode(&queued.group_id_hex)
            .map_err(|e| MLSError::Internal(format!("send journal group_id: {e}")))?;
        let frame_nonce: [u8; 32] = STANDARD
            .decode(queued.frame_nonce_b64.as_deref().unwrap_or_default())
            .ok()
            .and_then(|nonce| nonce.try_into().ok())
            .ok_or_else(|| {
                MLSError::Internal("send journal frame nonce must be 32 bytes".into())
            })?;
        let archive_commitment = PrivateMessageAadEnvelope::for_payload(
            &frame_nonce,
            queued.labyrinth_frame_json.as_bytes(),
        )
        .archive_commitment;
        let original_sender_attestation: OriginalSenderArchiveAttestationEnvelope =
            serde_json::from_str(
                queued
                    .original_sender_attestation_json
                    .as_deref()
                    .unwrap_or_default(),
            )
            .map_err(|error| {
                MLSError::Cryptography(format!(
                    "send journal original sender archive attestation: {error}"
                ))
            })?;
        let (rcpt_seq, _rcpt_gen, archived_json) =
            chat_wire::parse_and_verify_i13_sequencer_receipt(
                receipt,
                receipt_key_sec1,
                &queued.sequencer_did,
                &queued.conversation_id,
                &group_id,
                queued.epoch.max(0) as u64,
                entry_id,
                &queued.message_id,
                &archive_commitment,
                Some(&original_sender_attestation),
            )?;
        let authoritative_seq = rcpt_seq as i64;
        if ordered_seq.is_some_and(|expected| expected != authoritative_seq) {
            return Err(MLSError::Cryptography(format!(
                "I13: receipt seq {authoritative_seq} != entry seq {ordered_seq:?}"
            )));
        }
        queued.seq = authoritative_seq;
        queued.sequencer_receipt_json = Some(archived_json);
        let unflushed_ack_cap = self
            .min_unflushed_labyrinth_queue_seq(&queued.conversation_id)?
            .map(|min_q_seq| min_q_seq - 1);
        let ts = now_ms();
        let journal_key = pending_send_key(&queued.conversation_id, &queued.message_id);

        self.require_db_mls()?.write_tx(|tx| {
            let mut gap_convo = None;
            if let Some(mut c) = tx.get_conversation(&queued.conversation_id)? {
                let prior_last_seq = c.last_seq;
                c.epoch = c.epoch.max(queued.epoch);
                if ordered_seq.is_some() || authoritative_seq == prior_last_seq.saturating_add(1) {
                    c.last_seq = prior_last_seq.max(authoritative_seq);
                } else if authoritative_seq > prior_last_seq.saturating_add(1) {
                    gap_convo = Some(c.clone());
                }
                c.updated_at_ms = ts;
                tx.upsert_conversation(&c)?;
            }
            let mut row = MessageRow {
                message_id: queued.message_id.clone(),
                conversation_id: queued.conversation_id.clone(),
                group_id,
                epoch: queued.epoch,
                seq: authoritative_seq,
                sender_did: queued.sender_did.clone(),
                sender_device_id: queued.sender_device_id.clone(),
                plaintext_json: queued.plaintext_json.clone(),
                created_at_ms: queued.created_at_ms,
                is_own: true,
            };
            let counter_key = chat_wire::send_counter_key(&queued.conversation_id);
            let confirmed = chat_wire::confirmed_send_counter(
                tx.get_account_meta(&counter_key)?.as_deref(),
                send_counter,
            )?;
            tx.put_account_meta(&counter_key, &confirmed.to_string(), ts)?;
            if let Some(acked_seq) = acknowledged_seq.filter(|s| *s >= 1) {
                let prior_durable_seq = tx
                    .get_conversation(&queued.conversation_id)?
                    .map(|c| {
                        if c.last_seq == authoritative_seq {
                            authoritative_seq.saturating_sub(1)
                        } else {
                            c.last_seq
                        }
                    })
                    .unwrap_or(0);
                let mut clamped_ack = acked_seq.min(prior_durable_seq);
                if let Some(cap) = unflushed_ack_cap {
                    clamped_ack = clamped_ack.min(cap);
                }
                if clamped_ack >= 1 {
                    let ack_key = format!("acked_seq:{}", queued.conversation_id);
                    let prev_acked = tx
                        .get_account_meta(&ack_key)?
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0);
                    if clamped_ack > prev_acked {
                        tx.put_account_meta(&ack_key, &clamped_ack.to_string(), ts)?;
                    }
                }
            }
            // Reconciliation of an old send can follow an archive-verified deletion.
            if tx.archive_frame_covered(&queued)? {
                wasm_archive_policy::observe_frame(tx, &queued)?;
                tx.dequeue_labyrinth_item(&queued.message_id)?;
                tx.delete_account_meta(&journal_key)?;
                row.plaintext_json = "{}".into();
                return Ok((row, gap_convo));
            }
            tx.insert_message(&row)?;
            let queued_bytes =
                serde_json::to_vec(&queued).map_err(|e| MLSError::Internal(e.to_string()))?;
            tx.put_labyrinth_state(
                &format!(
                    "native.message:{}:{}",
                    queued.conversation_id, queued.message_id
                ),
                &queued_bytes,
                ts,
            )?;
            tx.dequeue_labyrinth_item(&queued.message_id)?;
            wasm_archive_policy::enqueue(tx, &queued)?;
            tx.delete_account_meta(&journal_key)?;
            // Track active-sender own-sent count on `channel` for relaxed PCS (`Spec §6.3 #5`).
            if tx
                .get_account_meta(&crate::security_policy::conversation_kind_key(
                    &queued.conversation_id,
                ))?
                .as_deref()
                == Some("channel")
            {
                let sent_key =
                    catbird_mls::client::channel_scaling::channel_own_sent_since_update_key(
                        &queued.conversation_id,
                    );
                let prev_sent = tx
                    .get_account_meta(&sent_key)?
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .unwrap_or(0);
                tx.put_account_meta(&sent_key, &(prev_sent.saturating_add(1)).to_string(), ts)?;
            }
            Ok((row, gap_convo))
        })
    }

    pub(crate) async fn remove_group_member_impl(
        &self,
        conversation_id: &str,
        target_did: &str,
    ) -> Result<(), MLSError> {
        if target_did.trim().is_empty() {
            return Err(MLSError::invalid_input("target_did must not be empty"));
        }
        if target_did == self.account_did {
            return Err(MLSError::invalid_input(
                "cannot remove own DID via removeGroupMember; use leaveConversation",
            ));
        }

        let convo_uuid = uuid_v4(conversation_id, "conversationId")?;
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let db = self.require_db_mls()?;
        let convo = db
            .backend()
            .get_conversation(conversation_id)?
            .ok_or_else(|| MLSError::group_not_found(format!("missing {conversation_id}")))?;
        let roster = crate::wasm_client_sync::stored_roster(db.backend(), conversation_id)?;
        let convo_kind =
            db.backend()
                .get_account_meta(&crate::security_policy::conversation_kind_key(
                    conversation_id,
                ))?;
        let actor_role = chat_wire::require_active_admin_or_channel_moderator(
            roster.as_ref(),
            convo_kind.as_deref(),
            &self.account_did,
            conversation_id,
        )?;
        let target_role = roster
            .as_ref()
            .and_then(|r| r.get(target_did))
            .and_then(|row| row["role"].as_str())
            .and_then(|raw| catbird_mls::groups::lifecycle::MemberRole::from_wire_str(raw).ok());
        catbird_mls::groups::lifecycle::enforce_channel_removal_policy(
            convo_kind.as_deref(),
            &self.account_did,
            actor_role,
            target_did,
            target_role,
        )?;
        let prior_coords = self.load_or_build_conversation_coords(conversation_id)?;
        let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let prior_epoch = prior_coords["epoch"].as_u64().unwrap_or(0);
        let prior_gen = prior_coords["generation"].as_i64().unwrap_or(0);
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;

        let (signer, auth_gen) = {
            let backend = db.backend();
            if let Some(signer_raw) = backend.get_labyrinth_state("device_signer_json")? {
                let signer: SignatureKeyPair = serde_json::from_slice(&signer_raw)
                    .map_err(|e| MLSError::Internal(e.to_string()))?;
                let auth_gen = backend
                    .get_account_meta("auth_generation")?
                    .and_then(|s| s.parse::<i64>().ok())
                    .unwrap_or(1)
                    .max(1);
                (signer, auth_gen)
            } else {
                return Err(MLSError::InvalidState("WasmMlsClient not enrolled".into()));
            }
        };

        let outcome = self
            .stage_and_submit_member_removal(
                RemoveMembersCommitParams {
                    conversation_id,
                    convo_uuid: &convo_uuid,
                    group_id: &convo.group_id,
                    prior: prior_coords,
                    prior_gen,
                    prior_sv,
                    prior_epoch,
                    prior_gch: &prior_gch,
                    prior_ctag: &prior_ctag,
                    session_token: &session_token,
                    canonical_dev_id: &canonical_dev_id,
                    signer: &signer,
                    auth_gen,
                    token_warming: None,
                },
                true,
                |group| {
                    let prefix = format!("{target_did}#");
                    let mut target_leaves = Vec::new();
                    let mut removed_leaves = Vec::new();
                    for m in group.members() {
                        if let Ok(id_str) = std::str::from_utf8(m.credential.serialized_content()) {
                            if let Some(dev_part) = id_str.strip_prefix(&prefix) {
                                target_leaves.push(m.index);
                                removed_leaves.push(json!({
                                    "$type": "blue.catbird.chat.defs#removeLeaf",
                                    "userDid": target_did,
                                    "deviceId": dev_part,
                                }));
                            }
                        }
                    }
                    if target_leaves.is_empty() {
                        return Ok(None);
                    }
                    Ok(Some((
                        target_leaves,
                        CommitTransitionSpec {
                            body_type: "blue.catbird.chat.defs#commitTransitionBody",
                            signature_domain: "CATBIRD-CHAT-COMMIT\0",
                            manifest: json!({
                                "participantChanges": [],
                                "leafChanges": removed_leaves,
                            }),
                            leave_request_id: None,
                            recovery_request_id: None,
                            removed_participant_did: Some(target_did.to_string()),
                        },
                    )))
                },
            )
            .await?;

        match outcome {
            MemberRemovalCommitOutcome::Submitted(submit_res) => {
                let applied = submit_res?;
                if !applied {
                    if let Some(convo_now) = db.backend().get_conversation(conversation_id)? {
                        self.sync_conversation_entries(
                            &session_token,
                            &canonical_dev_id,
                            &signer,
                            &convo_now,
                        )
                        .await?;
                    }
                }
            }
            MemberRemovalCommitOutcome::NoTargets => {
                // A zero-leaf participant (e.g. a pending invitee) needs only Step 2 (policy).
                db.write_tx(|tx| put_participant_removal(tx, conversation_id, target_did))?;
            }
        }

        // Step 2 removes the zero-leaf participant by signed `#policyTransitionBody`; `sync`
        // resumes it after a lost response or a Commit recovered from its journal.
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let (_, gap) = self
            .complete_participant_removals(
                &session_token,
                &canonical_dev_id,
                &signer,
                auth_gen,
                conversation_id,
            )
            .await?;
        if gap {
            if let Some(convo_now) = db.backend().get_conversation(conversation_id)? {
                self.sync_conversation_entries(
                    &session_token,
                    &canonical_dev_id,
                    &signer,
                    &convo_now,
                )
                .await?;
            }
        }
        Ok(())
    }

    /// Remove zero-leaf participants whose leaf-removal Commit is applied, by a
    /// `#policyTransitionBody` at the server's current coordinate. Runs after a nominal
    /// removal and during conversation `sync`, so a Commit accepted without its response
    /// (and recovered from its journal) still completes. Returns `(mutated, gap)`.
    pub(crate) async fn complete_participant_removals(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        conversation_id: &str,
    ) -> Result<(bool, bool), MLSError> {
        self.complete_participant_removals_with_state(
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
            conversation_id,
            None,
        )
        .await
    }

    pub(crate) async fn complete_participant_removals_with_state(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        conversation_id: &str,
        prefetched_state: Option<&Value>,
    ) -> Result<(bool, bool), MLSError> {
        let db = self.require_db_mls()?;
        let intents = participant_removal_dids(db.backend(), conversation_id)?;
        if intents.is_empty() {
            return Ok((false, false));
        }
        if self.is_conversation_closed(conversation_id)? {
            db.write_tx(|tx| clear_participant_removals(tx, conversation_id))?;
            return Ok((false, false));
        }
        let mut state: Option<Value> = prefetched_state.cloned();
        let mut mutated = false;
        let mut gap = false;
        for target_did in intents {
            // Wait while the leaf-removal Commit is in flight; forget a rejected one.
            let local = {
                let backend = db.backend();
                if let Some(convo) = backend.get_conversation(conversation_id)? {
                    let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(backend))?;
                    if let Some(group) =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    {
                        let prefix = format!("{target_did}#");
                        let has_leaf = group.members().any(|m| {
                            std::str::from_utf8(m.credential.serialized_content())
                                .is_ok_and(|id| id.starts_with(&prefix))
                        });
                        let has_journal =
                            !commit_transition_ids(backend, conversation_id)?.is_empty();
                        Some((has_leaf, has_journal))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            match local {
                Some((false, _)) => {}
                Some((true, true)) => continue,
                None | Some((true, false)) => {
                    db.write_tx(|tx| remove_participant_removal(tx, conversation_id, &target_did))?;
                    continue;
                }
            }

            let current = match state.take() {
                Some(current) => current,
                None => match self
                    .ds_signed_get(
                        session_token,
                        canonical_dev_id,
                        "blue.catbird.chat.getConversationState",
                        &[
                            ("actorDeviceId", canonical_dev_id),
                            ("conversationId", conversation_id),
                        ],
                        signer,
                    )
                    .await
                {
                    Ok(current) => current,
                    Err(err) if refusal_code(&err).as_deref() == Some("ConversationNotFound") => {
                        db.write_tx(|tx| {
                            remove_participant_removal(tx, conversation_id, &target_did)
                        })?;
                        continue;
                    }
                    Err(err) => return Err(err),
                },
            };
            let all_participants = match current.get("state") {
                Some(state_obj) => {
                    self.state_participants_json_full(
                        session_token,
                        conversation_id,
                        canonical_dev_id,
                        signer,
                        state_obj,
                    )
                    .await?
                }
                None => Vec::new(),
            };
            let participant = all_participants
                .iter()
                .find(|p| p["userDid"].as_str() == Some(target_did.as_str()));
            let Some(participant) = participant else {
                db.write_tx(|tx| remove_participant_removal(tx, conversation_id, &target_did))?;
                state = Some(current);
                continue;
            };
            let Some(prior_raw) = current.pointer("/state/coordinates") else {
                state = Some(current);
                continue;
            };
            if participant["leafCount"].as_u64().unwrap_or(0) > 0 {
                // The server has not accepted the leaf removal yet.
                state = Some(current);
                continue;
            }
            let prior = chat_wire::canonicalize_wire_coordinate(prior_raw, Some(conversation_id))?;
            let mut next = prior.clone();
            next["stateVersion"] = json!(prior["stateVersion"].as_i64().unwrap_or(0) + 1);
            let transition_id = uuid::Uuid::new_v4().to_string();
            let body = json!({
                "$type": "blue.catbird.chat.defs#policyTransitionBody",
                "signatureDomain": "CATBIRD-CHAT-POLICY\0",
                "transitionId": transition_id,
                "idempotencyKey": transition_id,
                "actorDid": self.account_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_gen,
                "prior": prior,
                "next": next,
                "participantChanges": [{
                    "$type": "blue.catbird.chat.defs#removeParticipant",
                    "userDid": target_did,
                }],
                "signedAt": chat_wire::now_rfc3339_millis(),
            });
            let answer = match self
                .submit_signed_chat_op(
                    session_token,
                    canonical_dev_id,
                    Some(auth_gen),
                    CanonicalOperation::SubmitTransition,
                    &body,
                    signer,
                )
                .await
            {
                Ok(answer) => answer,
                Err(err) => {
                    if refusal_code(&err).as_deref() == Some("StaleCoordinates") {
                        // Another transition took this coordinate; a later sync retries.
                        continue;
                    }
                    if is_terminal_refusal(&err) {
                        // Definitively refused (e.g. this device is no longer an admin).
                        db.write_tx(|tx| {
                            remove_participant_removal(tx, conversation_id, &target_did)
                        })?;
                    }
                    return Err(err);
                }
            };
            mutated = true;
            let new_seq = answer["entry"]["seq"].as_i64().unwrap_or_default();
            let coords_str =
                serde_json::to_string(&next).map_err(|e| MLSError::Internal(e.to_string()))?;
            let ts = now_ms();
            gap |= db.write_tx(|tx| {
                remove_participant_removal(tx, conversation_id, &target_did)?;
                let Some(mut c) = tx.get_conversation(conversation_id)? else {
                    return Ok(false);
                };
                // Behind unseen entries, let `sync` apply them and this policy echo in order.
                if new_seq != c.last_seq.saturating_add(1) {
                    return Ok(new_seq > c.last_seq);
                }
                c.last_seq = new_seq;
                c.updated_at_ms = ts;
                tx.upsert_conversation(&c)?;
                tx.put_account_meta(
                    &format!("conversation_coords:{conversation_id}"),
                    &coords_str,
                    ts,
                )?;
                apply_verified_roster_effects(
                    tx,
                    conversation_id,
                    SignedMutationKind::PolicyTransition,
                    &body,
                    ts,
                )?;
                let removed_dids =
                    chat_wire::removed_participants(SignedMutationKind::PolicyTransition, &body);
                record_invite_link_removals(tx, conversation_id, &removed_dids, new_seq, ts)?;
                crate::wasm_client_sync::record_removed_dids_in_timeline(
                    tx,
                    conversation_id,
                    new_seq,
                    &removed_dids,
                    ts,
                )?;
                if let Some(updated_roster) =
                    crate::wasm_client_sync::stored_roster(tx, conversation_id)?
                {
                    let is_channel = tx
                        .get_account_meta(&crate::security_policy::conversation_kind_key(
                            conversation_id,
                        ))?
                        .is_some_and(|k| k == "channel");
                    if is_channel
                        || tx
                            .get_account_meta(&catbird_mls::workspaces::channel_role_timeline_key(
                                conversation_id,
                            ))?
                            .is_some()
                    {
                        crate::wasm_client_sync::record_roster_roles_in_timeline(
                            tx,
                            conversation_id,
                            new_seq,
                            &updated_roster,
                            ts,
                        )?;
                    }
                }
                Ok(false)
            })?;
        }
        Ok((mutated, gap))
    }

    pub(crate) async fn update_group_metadata_impl(
        &self,
        conversation_id: &str,
        title: String,
        description: String,
    ) -> Result<GroupMetadataRow, MLSError> {
        self.update_group_metadata_inner(conversation_id, Some(title), Some(description), None)
            .await
    }

    pub(crate) async fn update_channel_workspace_binding_impl(
        &self,
        conversation_id: &str,
        binding: catbird_mls::metadata::WorkspaceBinding,
    ) -> Result<GroupMetadataRow, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        self.update_group_metadata_inner(conversation_id, None, None, Some(binding))
            .await
    }

    async fn update_group_metadata_inner(
        &self,
        conversation_id: &str,
        title_override: Option<String>,
        description_override: Option<String>,
        workspace_binding_override: Option<catbird_mls::metadata::WorkspaceBinding>,
    ) -> Result<GroupMetadataRow, MLSError> {
        let db = self.require_db_mls()?;
        let ts = now_ms();
        let backend = db.backend();
        let convo = backend
            .get_conversation(conversation_id)?
            .ok_or_else(|| MLSError::group_not_found(format!("missing {conversation_id}")))?;
        let existing_meta = backend.get_group_metadata(conversation_id)?;
        let next_ver = existing_meta
            .as_ref()
            .map(|m| m.metadata_version.saturating_add(1))
            .unwrap_or(1);
        let preserved_avatar = existing_meta
            .as_ref()
            .and_then(chat_wire::space_avatar_from_metadata_row);

        let mut meta_v1 = existing_meta
            .as_ref()
            .map(chat_wire::group_metadata_v1_from_row)
            .unwrap_or_else(|| GroupMetadataV1::new("", ""));
        if let Some(ref binding) = workspace_binding_override {
            let roster = crate::wasm_client_sync::stored_roster(backend, conversation_id)?;
            chat_wire::require_active_admin(roster.as_ref(), &self.account_did, conversation_id)?;
            catbird_mls::metadata::validate_workspace_binding_transition(
                meta_v1.workspace_binding.as_ref(),
                Some(binding),
                "admin",
            )?;
            meta_v1.workspace_binding = Some(binding.clone());
        }
        meta_v1.version = 1;
        if let Some(title) = title_override {
            meta_v1.title = title;
        }
        if let Some(description) = description_override {
            meta_v1.description = description;
        }
        meta_v1.avatar_blob_locator = None;
        meta_v1.avatar_content_type = preserved_avatar
            .as_ref()
            .and_then(|avatar| avatar.mime_type.clone());
        meta_v1.space_avatar = preserved_avatar;
        meta_v1.extra.insert(
            "historyBackup".into(),
            json!(wasm_archive_policy::current_enabled(
                backend,
                conversation_id
            )?),
        );
        let serialized = serde_json::to_vec(&meta_v1)
            .map_err(|e| MLSError::Internal(format!("serialize GroupMetadataV1: {e}")))?;
        validate_metadata_snapshot_size(&serialized)?;

        let row = chat_wire::group_metadata_row_from_v1(
            conversation_id,
            next_ver,
            convo.epoch,
            &meta_v1,
            ts,
        )?;

        let maybe_live = if let (Some((session_token, dev_id)), Ok(convo_uuid), Some(signer_raw)) = (
            self.live_session(),
            uuid::Uuid::parse_str(conversation_id.trim()),
            backend.get_labyrinth_state("device_signer_json")?,
        ) {
            let signer: SignatureKeyPair = serde_json::from_slice(&signer_raw)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let auth_gen = backend
                .get_account_meta("auth_generation")?
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(1)
                .max(1);
            let overlay = KvWriteOverlay::new(backend);
            let snap_opt = {
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
                if let Some(mut group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                {
                    let epoch_u64 = group.epoch().as_u64();
                    let (gch, ctag) =
                        chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
                    let meta_key = derive_metadata_key_from_group(
                        &mut group,
                        provider.crypto(),
                        provider.storage(),
                        &convo.group_id,
                        epoch_u64,
                    )
                    .map_err(|e| MLSError::Cryptography(format!("derive metadata key: {e}")))?;
                    let tid = uuid::Uuid::new_v4().to_string();
                    let nonce: [u8; 12] = random_array()?;
                    let ct = encrypt_metadata_snapshot_with_nonce(
                        &meta_key,
                        &convo.group_id,
                        epoch_u64,
                        next_ver as u64,
                        &nonce,
                        &meta_v1,
                    )?;
                    validate_metadata_snapshot_size(&ct)?;
                    let snap = json!({
                        "authorProof": {
                            "authGenerationAtOrigin": auth_gen,
                            "authorDeviceId": dev_id,
                            "authorDid": self.account_did,
                            "authorKeyId": derive_key_id(signer.public()),
                            "deviceStatusAtOrigin": "active",
                            "originSeq": convo.last_seq.saturating_add(1),
                            "originTransitionId": tid,
                            "roleAtOrigin": "admin",
                            "signaturePublicKey": STANDARD.encode(signer.public()),
                        },
                        "ciphertext": { "$bytes": STANDARD.encode(&ct) },
                        "ciphertextSha256": STANDARD.encode(Sha256::digest(&ct)),
                        "ciphertextSize": ct.len(),
                        "coordinate": {
                            "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
                            "conversationId": STANDARD.encode(convo_uuid.as_bytes()),
                            "epoch": epoch_u64,
                            "generation": convo.generation,
                            "groupContextHash": { "$bytes": STANDARD.encode(gch) },
                            "groupId": { "$bytes": STANDARD.encode(&convo.group_id) },
                        },
                        "metadataVersion": next_ver,
                        "nonce": { "$bytes": STANDARD.encode(nonce) },
                        "originTransitionId": tid,
                    });
                    Some((tid, snap))
                } else {
                    None
                }
            };
            snap_opt.map(|(tid, snap)| {
                (
                    session_token,
                    dev_id,
                    signer,
                    auth_gen,
                    tid,
                    snap,
                    overlay.into_batch(),
                )
            })
        } else {
            None
        };

        if let Some((session_token, dev_id, signer, auth_gen, tid, snap, kv_batch)) = maybe_live {
            let prior_coords = self.load_or_build_conversation_coords(conversation_id)?;
            let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
            let mut next_coords = prior_coords.clone();
            next_coords["stateVersion"] = json!(prior_sv + 1);
            let snap_str =
                serde_json::to_string(&snap).map_err(|e| MLSError::Internal(e.to_string()))?;
            let body = json!({
                "$type": "blue.catbird.chat.defs#metadataTransitionBody",
                "signatureDomain": "CATBIRD-CHAT-METADATA\0",
                "transitionId": tid,
                "idempotencyKey": tid,
                "actorDid": self.account_did,
                "actorDeviceId": dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_gen,
                "prior": prior_coords,
                "next": next_coords,
                "metadataSnapshot": snap,
                "signedAt": chat_wire::now_rfc3339_millis(),
            });
            // Verified as the transition signed here: its signed `next` is the new state.
            self.submit_signed_chat_op(
                &session_token,
                &dev_id,
                Some(auth_gen),
                CanonicalOperation::SubmitTransition,
                &body,
                &signer,
            )
            .await?;
            let coords_str = serde_json::to_string(&next_coords)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            db.write_tx(|tx| {
                kv_batch.apply(tx)?;
                tx.upsert_group_metadata(&row)?;
                let seq_for_policy = tx
                    .get_conversation(conversation_id)?
                    .map(|c| c.last_seq.saturating_add(1))
                    .unwrap_or(1);
                if let Some(ref binding) = meta_v1.workspace_binding {
                    crate::wasm_client_sync::record_post_policy_in_timeline(
                        tx,
                        conversation_id,
                        seq_for_policy,
                        binding.post_policy,
                        ts,
                    )?;
                }
                if let Some(mut c) = tx.get_conversation(conversation_id)? {
                    c.title = row.title.clone();
                    c.updated_at_ms = ts;
                    tx.upsert_conversation(&c)?;
                }
                tx.put_account_meta(
                    &format!("metadata_snapshot_json:{conversation_id}"),
                    &snap_str,
                    ts,
                )?;
                tx.put_account_meta(
                    &format!("conversation_coords:{conversation_id}"),
                    &coords_str,
                    ts,
                )
            })?;
        } else {
            db.write_tx(|tx| {
                tx.upsert_group_metadata(&row)?;
                let seq_for_policy = tx
                    .get_conversation(conversation_id)?
                    .map(|c| c.last_seq.saturating_add(1))
                    .unwrap_or(1);
                if let Some(ref binding) = meta_v1.workspace_binding {
                    crate::wasm_client_sync::record_post_policy_in_timeline(
                        tx,
                        conversation_id,
                        seq_for_policy,
                        binding.post_policy,
                        ts,
                    )?;
                }
                if let Some(mut c) = tx.get_conversation(conversation_id)? {
                    c.title = row.title.clone();
                    c.updated_at_ms = ts;
                    tx.upsert_conversation(&c)?;
                }
                Ok(())
            })?;
        }
        Ok(row)
    }

    /// Submit this device's own Commit-bearing transition `body` (`I6`: outside `write_tx`),
    /// journaled as `pending` under [`commit_transition_key`] before HTTP. A verified answer
    /// applies, in one transaction, the staged MLS batch, its epoch, the signed `next`, metadata
    /// snapshot and manifest participant effects on the verified roster, and the cursor (only
    /// onto the next entry), erases this journal and prunes every one it supersedes: `true`. A
    /// verified answer past a cursor gap changes nothing, since the entries before it still need
    /// this epoch's roster; the own echo in sync applies the journal: `false`. Either way the
    /// sequenced Commit moved the coordinate, so its verified answer drops any leaf-recovery
    /// authorization. A lost, transient or unverifiable answer is an error that keeps the
    /// journal for that echo; a terminal refusal erases this journal alone, since mls-ds will
    /// never sequence those bytes.
    pub(crate) async fn submit_own_commit(
        &self,
        session_token: &str,
        device_id: &str,
        auth_gen: i64,
        signer: &SignatureKeyPair,
        body: &Value,
        pending: chat_wire::PendingCommitTransition,
    ) -> Result<bool, MLSError> {
        let db = self.require_db_mls()?;
        let (cid, transition_id) = (
            pending.conversation_id.as_str(),
            pending.transition_id.as_str(),
        );
        db.write_tx(|tx| put_commit_transition(tx, &pending))?;
        let answer = match self
            .submit_signed_chat_op(
                session_token,
                device_id,
                Some(auth_gen),
                CanonicalOperation::SubmitTransition,
                body,
                signer,
            )
            .await
        {
            Ok(answer) => answer,
            Err(error) => {
                if is_terminal_refusal(&error) {
                    db.write_tx(|tx| remove_commit_transition(tx, cid, transition_id))?;
                }
                return Err(error);
            }
        };
        // `submit_signed_chat_op` verified this entry as the request signed here.
        let seq = answer["entry"]["seq"].as_i64().unwrap_or_default();
        let coords = serde_json::to_string(&pending.next)?;
        let snapshot = serde_json::to_string(&body["metadataSnapshot"])?;
        let generation = pending.next["generation"].as_i64().unwrap_or_default();
        let epoch = pending.next["epoch"].as_i64().unwrap_or_default();
        let ts = now_ms();
        let (applied, applied_group_id) = db.write_tx(|tx| {
            tx.delete_account_meta(&chat_wire::leaf_recovery_authorization_key(cid))?;
            let convo = tx.get_conversation(cid)?;
            if convo
                .as_ref()
                .is_some_and(|c| seq > c.last_seq.saturating_add(1))
            {
                return Ok((false, None));
            }
            pending.kv_batch.apply(tx)?;
            let advances_epoch = convo.as_ref().is_some_and(|c| epoch > c.epoch);
            let mut applied_group_id = None;
            if let Some(mut c) = convo {
                applied_group_id = Some(c.group_id.clone());
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
                let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                    .map_err(|e| {
                        MLSError::Cryptography(format!("load group after own commit: {e:?}"))
                    })?
                    .ok_or_else(|| MLSError::group_not_found(cid))?;
                if let Some(prior) = pending.prior["epoch"].as_u64() {
                    crate::wasm_client_sync::advance_wasm_counter_epoch(
                        tx, cid, generation, prior, &group, ts,
                    )?;
                }
                c.epoch = epoch;
                if seq == c.last_seq.saturating_add(1) {
                    c.last_seq = seq;
                }
                c.updated_at_ms = ts;
                tx.upsert_conversation(&c)?;
            }
            tx.put_account_meta(&format!("metadata_snapshot_json:{cid}"), &snapshot, ts)?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &coords, ts)?;
            // The verified answer applies its own transition, participant effects included; its
            // echo then moves only the cursor.
            if let Some(kind) = body["$type"]
                .as_str()
                .and_then(SignedMutationKind::from_type_id)
            {
                apply_verified_roster_effects(tx, cid, kind, body, ts)?;
                let removed_dids = chat_wire::removed_participants(kind, body);
                if kind == SignedMutationKind::CommitTransition {
                    if let Some(target_did) = &pending.removed_participant_did {
                        put_participant_removal(tx, cid, target_did)?;
                    }
                    record_invite_link_removals(tx, cid, &removed_dids, seq, ts)?;
                } else if kind == SignedMutationKind::LeaveCommitFulfillment {
                    purge_pending_join_adds_for_dids(tx, cid, &removed_dids, ts)?;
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
                            record_invite_link_removals(tx, cid, &removed_dids, seq, ts)?;
                        } else {
                            purge_pending_join_adds_for_dids(tx, cid, &removed_dids, ts)?;
                            for leave_id in &batch_leave_ids {
                                tx.delete_account_meta(
                                    &crate::security_policy::verified_leave_request_key(
                                        cid, leave_id,
                                    ),
                                )?;
                            }
                        }
                    }
                }
            }
            if tx
                .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                .as_deref()
                == Some("channel")
            {
                if let Some(ref gid) = applied_group_id {
                    let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
                    if let Some(group) =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(gid))
                            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    {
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
                        let d1_key = catbird_mls::client::channel_scaling::channel_d1_state_key(cid);
                        let mut d1_state: catbird_mls::client::channel_scaling::ChannelD1VerificationState = tx
                            .get_account_meta(&d1_key)?
                            .and_then(|raw| serde_json::from_str(&raw).ok())
                            .unwrap_or_default();
                        d1_state.sync_with_live_leaves(&live_leaves, ts);
                        tx.put_account_meta(&d1_key, &serde_json::to_string(&d1_state)?, ts)?;
                        tx.put_account_meta(
                            &catbird_mls::client::channel_scaling::channel_leaf_count_key(cid),
                            &live_leaves.len().to_string(),
                            ts,
                        )?;
                        let kind = body["$type"]
                            .as_str()
                            .and_then(SignedMutationKind::from_type_id);
                        if let Some(kind) = kind.filter(|_| advances_epoch) {
                            crate::wasm_channel_archive::apply_channel_commit_era_tx(
                                tx,
                                &group,
                                &provider,
                                cid,
                                generation.max(0) as u64,
                                &catbird_mls::client::channel_archive::extract_commit_era_factors(
                                    kind, body, false,
                                ),
                                &self.account_did,
                                ts,
                            )?;
                        }
                    }
                }
                tx.put_account_meta(
                    &catbird_mls::client::channel_scaling::channel_own_sent_since_update_key(cid),
                    "0",
                    ts,
                )?;
                tx.put_account_meta(
                    &catbird_mls::client::channel_scaling::channel_last_path_update_ms_key(cid),
                    &ts.to_string(),
                    ts,
                )?;
                tx.delete_account_meta(
                    &catbird_mls::client::channel_scaling::channel_join_self_update_due_key(
                        cid, generation,
                    ),
                )?;
                if let Some(prior_epoch) = pending.prior["epoch"].as_u64() {
                    tx.delete_account_meta(
                        &catbird_mls::client::channel_scaling::channel_committer_spread_ready_key(
                            cid,
                            prior_epoch,
                        ),
                    )?;
                }
            }
            remove_commit_transition(tx, cid, transition_id)?;
            prune_commit_transitions(tx, cid, generation, epoch, false)?;
            Ok((true, applied_group_id))
        })?;
        if let Some(gid) = applied_group_id {
            self.evict_epoch_roster_cache(&gid);
        }
        Ok(applied)
    }

    /// Close `conversation_id` on `mls-ds` (`O7`, `I14`): a `conversationCloseBody` retiring the
    /// current coordinate (`stateVersion + 1`, `superseded`), its exact `signedRequest` journaled
    /// under [`conversation_close_key`] before HTTP. A close already journaled is replayed byte
    /// for byte, never re-signed. Errors when the close is not applied yet; its journal then
    /// stays for [`Self::complete_pending_close`] unless mls-ds refused it for good.
    pub(crate) async fn close_conversation_live(
        &self,
        session_token: &str,
        device_id: &str,
        conversation_id: &str,
        conversation_kind: &str,
    ) -> Result<(), MLSError> {
        if self.is_conversation_closed(conversation_id)? {
            return Ok(());
        }
        let db = self.require_db_mls()?;
        let key = conversation_close_key(conversation_id);
        let raw = match db.backend().get_account_meta(&key)? {
            Some(raw) => raw,
            None => {
                let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
                let prior = self.load_or_build_conversation_coords(conversation_id)?;
                let mut retired = prior.clone();
                retired["stateVersion"] = json!(prior["stateVersion"].as_i64().unwrap_or(0) + 1);
                retired["lifecycle"] = json!("superseded");
                let transition = uuid::Uuid::new_v4().to_string();
                let body = json!({
                    "$type": "blue.catbird.chat.defs#conversationCloseBody",
                    "signatureDomain": "CATBIRD-CHAT-CLOSE\0",
                    "transitionId": transition,
                    "idempotencyKey": transition,
                    "actorDid": self.account_did,
                    "actorDeviceId": device_id,
                    "keyId": derive_key_id(signer.public()),
                    "authGeneration": auth_gen,
                    "conversationKind": conversation_kind,
                    "prior": prior,
                    "retired": retired,
                    "signedAt": chat_wire::now_rfc3339_millis(),
                });
                let prepared = chat_wire::sign_clean_chat_mutation(
                    &self.account_did,
                    device_id,
                    Some(auth_gen),
                    CanonicalOperation::CloseConversation,
                    &body,
                    &signer,
                )?;
                let mut wire: Value =
                    serde_json::from_slice(prepared.body.as_deref().unwrap_or_default())?;
                let raw = wire["signedRequest"].take().to_string();
                db.write_tx(|tx| tx.put_account_meta(&key, &raw, now_ms()))?;
                raw
            }
        };
        self.replay_journaled_close(session_token, conversation_id, &raw)
            .await
    }

    /// Sync replays this conversation's journaled close, if any, before its entries: a lost close
    /// answer never arrives as an echo once mls-ds wipes the conversation. `true` when the
    /// verified answer closed it; `false` when nothing is journaled or the replay failed (its
    /// journal stays for the next sync unless mls-ds refused it for good).
    pub(crate) async fn complete_pending_close(
        &self,
        session_token: &str,
        conversation_id: &str,
    ) -> Result<bool, MLSError> {
        let key = conversation_close_key(conversation_id);
        let Some(raw) = self.require_db_mls()?.backend().get_account_meta(&key)? else {
            return Ok(false);
        };
        Ok(self
            .replay_journaled_close(session_token, conversation_id, &raw)
            .await
            .is_ok())
    }

    /// POST the journaled close `raw` (the exact `signedRequest` JSON) of `cid`. A verified
    /// answer applies the terminal close at the coordinate this device signed, moving the cursor
    /// only onto the next entry; that write erases the journal. A lost, transient or
    /// unverifiable answer keeps the journal for the identical replay, which mls-ds answers with
    /// its recorded result even after the close wipe. A terminal refusal (e.g.
    /// `StaleCoordinates`) erases it: those bytes never land, and the next close signs afresh.
    async fn replay_journaled_close(
        &self,
        session_token: &str,
        cid: &str,
        raw: &str,
    ) -> Result<(), MLSError> {
        let request = format!("{{\"signedRequest\":{raw}}}").into_bytes();
        let answer = match self
            .ds_post_json(
                session_token,
                "blue.catbird.chat.closeConversation",
                request,
            )
            .await
        {
            Ok(answer) => answer,
            Err(error) => {
                if is_terminal_refusal(&error) {
                    self.require_db_mls()?
                        .write_tx(|tx| tx.delete_account_meta(&conversation_close_key(cid)))?;
                }
                return Err(error);
            }
        };
        let sent: Value = serde_json::from_str(raw)?;
        let answer: Value = serde_json::from_slice(&answer)
            .map_err(|error| MLSError::Cryptography(format!("parse close answer: {error}")))?;
        let seq = verify_own_close_answer(&answer, &sent, cid)?;
        let entry = answer
            .get("result")
            .unwrap_or(&answer)
            .get("entry")
            .ok_or_else(|| MLSError::Cryptography("own close answer missing entry".into()))?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &entry["signedRequest"],
            SignedMutationKind::ConversationClose,
            signer.public(),
        )?;
        let sequencer_did = self
            .require_db_mls()?
            .backend()
            .get_conversation(cid)?
            .map(|conversation| conversation.sequencer_did)
            .unwrap_or_else(|| self.home_ds_did.clone());
        self.verify_control_entry_receipt(
            session_token,
            &sequencer_did,
            cid,
            entry,
            &verified_body,
            &request_digest,
        )
        .await?;
        let retired = chat_wire::canonicalize_wire_coordinate(&sent["body"]["retired"], None)?;
        let last_seq = self
            .require_db_mls()?
            .backend()
            .get_conversation(cid)?
            .map(|c| c.last_seq);
        let terminal_seq =
            Some(seq).filter(|seq| last_seq.map(|last| last.saturating_add(1)) == Some(*seq));
        self.apply_terminal_close(cid, Some(&retired), terminal_seq)
    }

    pub(crate) fn list_members_impl(&self, conversation_id: &str) -> Result<Vec<Value>, MLSError> {
        let db = self.require_db_mls()?;
        let Some(convo) = db.backend().get_conversation(conversation_id)? else {
            return Ok(Vec::new());
        };
        let roster = self.cached_epoch_roster(&convo.group_id, convo.epoch)?;
        let verified_roster = stored_roster(db.backend(), conversation_id)?;
        let mut out = Vec::with_capacity(roster.member_dids.len());
        for did in roster.member_dids {
            let row = verified_roster.as_ref().and_then(|vr| vr.get(&did));
            let role = row.and_then(|row| row["role"].as_str()).unwrap_or("member");
            let status = row
                .and_then(|row| row["status"].as_str())
                .unwrap_or("active");
            out.push(json!({
                "did": did.clone(),
                "handle": did,
                "displayName": Value::Null,
                "role": role,
                "status": status,
            }));
        }
        Ok(out)
    }

    pub(crate) async fn promote_member_impl(
        &self,
        conversation_id: &str,
        target_did: &str,
    ) -> Result<(), MLSError> {
        self.change_participant_role_impl(conversation_id, target_did, "admin")
            .await
    }

    pub(crate) async fn demote_member_impl(
        &self,
        conversation_id: &str,
        target_did: &str,
    ) -> Result<(), MLSError> {
        self.change_participant_role_impl(conversation_id, target_did, "member")
            .await
    }

    /// Promote or demote an active group participant (`blue.catbird.chat.defs#changeParticipantRole`)
    /// via a signed `#policyTransitionBody` (`CATBIRD-CHAT-POLICY\0`).
    ///
    /// Enforces group-only, active-admin caller, active target participant, and last-active-admin
    /// retention locally before any HTTP call. Retries on `StaleCoordinates` after syncing
    /// conversation entries and updates stored coordinates and the local verified roster via
    /// [`apply_verified_roster_effects`].
    pub(crate) async fn change_participant_role_impl(
        &self,
        conversation_id: &str,
        target_did: &str,
        target_role: &str,
    ) -> Result<(), MLSError> {
        const MAX_ROLE_TRANSITION_ATTEMPTS: usize = 3;

        let convo_uuid = uuid_v4(conversation_id, "conversationId")?;
        let canonical_cid = convo_uuid.hyphenated().to_string();
        let trimmed_target = target_did.trim();
        if trimmed_target.is_empty() {
            return Err(MLSError::invalid_input("targetDid must not be empty"));
        }
        let normalized_target = normalize_account_did(trimmed_target)?;
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;

        for attempt in 0..MAX_ROLE_TRANSITION_ATTEMPTS {
            let db = self.require_db_mls()?;
            let convo = db
                .backend()
                .get_conversation(&canonical_cid)?
                .ok_or_else(|| MLSError::group_not_found(format!("missing {canonical_cid}")))?;
            if self.is_conversation_closed(&canonical_cid)? {
                return Err(MLSError::InvalidState("conversation is closed".into()));
            }
            let kind_meta =
                db.backend()
                    .get_account_meta(&crate::security_policy::conversation_kind_key(
                        &canonical_cid,
                    ))?;
            let verified_roster = stored_roster(db.backend(), &canonical_cid)?;

            if let Err(policy_err) = crate::security_policy::validate_role_transition_request(
                kind_meta.as_deref(),
                verified_roster.as_ref(),
                &self.account_did,
                &normalized_target,
                target_role,
            ) {
                return Err(match policy_err {
                    crate::security_policy::RoleTransitionPolicyError::RosterUnverified => {
                        MLSError::RosterUnverified {
                            conversation_id: canonical_cid.clone(),
                        }
                    }
                    crate::security_policy::RoleTransitionPolicyError::InvalidRole(_) => {
                        MLSError::invalid_input(policy_err.to_string())
                    }
                    _ => MLSError::InvalidState(policy_err.to_string()),
                });
            }
            chat_wire::require_active_admin(
                verified_roster.as_ref(),
                &self.account_did,
                &canonical_cid,
            )?;

            let prior_coords = self.load_or_build_conversation_coords(&canonical_cid)?;
            let transition_id = uuid::Uuid::new_v4().to_string();
            let (policy_body, next_coords) =
                crate::security_policy::build_change_participant_role_policy_body(
                    &transition_id,
                    &self.account_did,
                    &canonical_dev_id,
                    &derive_key_id(signer.public()),
                    auth_gen,
                    &prior_coords,
                    &normalized_target,
                    target_role,
                    &chat_wire::now_rfc3339_millis(),
                )
                .map_err(MLSError::Internal)?;

            let answer = match self
                .submit_signed_chat_op(
                    &session_token,
                    &canonical_dev_id,
                    Some(auth_gen),
                    CanonicalOperation::SubmitTransition,
                    &policy_body,
                    &signer,
                )
                .await
            {
                Ok(answer) => answer,
                Err(err)
                    if refusal_code(&err).as_deref() == Some("StaleCoordinates")
                        && attempt + 1 < MAX_ROLE_TRANSITION_ATTEMPTS =>
                {
                    let _ = self
                        .sync_conversation_entries(
                            &session_token,
                            &canonical_dev_id,
                            &signer,
                            &convo,
                        )
                        .await?;
                    continue;
                }
                Err(err) => return Err(err),
            };

            let new_seq = answer["entry"]["seq"].as_i64().unwrap_or_default();
            let coords_str = serde_json::to_string(&next_coords)
                .map_err(|e| MLSError::Internal(e.to_string()))?;
            let ts = now_ms();
            let needs_gap_sync = db.write_tx(|tx| {
                let Some(mut c) = tx.get_conversation(&canonical_cid)? else {
                    return Ok(false);
                };
                // Behind unseen entries, let sync apply them and this policy echo in order.
                if new_seq != c.last_seq.saturating_add(1) {
                    return Ok(new_seq > c.last_seq);
                }
                c.last_seq = new_seq;
                c.updated_at_ms = ts;
                tx.upsert_conversation(&c)?;
                tx.put_account_meta(
                    &format!("conversation_coords:{canonical_cid}"),
                    &coords_str,
                    ts,
                )?;
                apply_verified_roster_effects(
                    tx,
                    &canonical_cid,
                    SignedMutationKind::PolicyTransition,
                    &policy_body,
                    ts,
                )?;
                Ok(false)
            })?;
            if needs_gap_sync {
                if let Some(convo_now) = db.backend().get_conversation(&canonical_cid)? {
                    let _ = self
                        .sync_conversation_entries(
                            &session_token,
                            &canonical_dev_id,
                            &signer,
                            &convo_now,
                        )
                        .await?;
                }
            }
            return Ok(());
        }

        Err(MLSError::InvalidState("StaleCoordinates".into()))
    }

    /// Leave `conversation_id` cleanly (`FC-07`):
    /// - Re-archives local history into `OwnerMailbox` when Labyrinth is enrolled.
    /// - Closes `direct` or solo-admin 1-member `group` conversations via `close_conversation_live`.
    /// - Refuses `LastAdminCannotLeave` when this account is the sole active admin in a multi-member group.
    /// - Submits `#zeroLeafLeaveBody` (`CATBIRD-CHAT-LEAVE-ZERO-LEAF\0`) when `leaf_count == 0`.
    /// - Submits `#leaveRequestBody` (`CATBIRD-CHAT-LEAVE-REQUEST\0`) when `leaf_count > 0`.
    pub(crate) async fn leave_conversation_impl(
        &self,
        conversation_id: &str,
    ) -> Result<LeaveConversationOutcome, MLSError> {
        let convo_uuid = uuid_v4(conversation_id, "conversationId")?;
        let canonical_cid = convo_uuid.hyphenated().to_string();
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;

        let rearchived_messages = self
            .rearchive_conversation_before_leave_impl(&canonical_cid)
            .await
            .unwrap_or(0);

        let load_verified_local =
            || -> Result<(bool, Option<String>, Option<Value>, Option<Value>), MLSError> {
                let db = self.require_db_mls()?;
                let backend = db.backend();
                let closed = self.is_conversation_closed(&canonical_cid)?;
                let kind = backend.get_account_meta(
                    &crate::security_policy::conversation_kind_key(&canonical_cid),
                )?;
                let roster = stored_roster(backend, &canonical_cid)?;
                let coords = stored_local_coordinates(backend, &canonical_cid)?;
                Ok((closed, kind, roster, coords))
            };

        let (mut is_locally_closed, mut local_kind, mut local_roster, mut local_coords) =
            load_verified_local()?;
        if !is_locally_closed
            && (local_kind.is_none() || local_roster.is_none() || local_coords.is_none())
        {
            if let Some(convo) = self
                .require_db_mls()?
                .backend()
                .get_conversation(&canonical_cid)?
            {
                self.sync_conversation_entries(&session_token, &canonical_dev_id, &signer, &convo)
                    .await?;
            }
            (is_locally_closed, local_kind, local_roster, local_coords) = load_verified_local()?;
        }

        let own_leaf_count = {
            let db = self.require_db_mls()?;
            match db.backend().get_conversation(&canonical_cid)? {
                Some(convo) => {
                    let provider = db.openmls_provider()?;
                    match MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    {
                        Some(group) => {
                            let prefix = format!("{}#", self.account_did);
                            group
                                .members()
                                .filter(|m| {
                                    std::str::from_utf8(m.credential.serialized_content())
                                        .is_ok_and(|id| id.starts_with(&prefix))
                                })
                                .count() as u64
                        }
                        None => 0,
                    }
                }
                None => 0,
            }
        };

        let action = crate::security_policy::decide_local_leave_action(
            is_locally_closed,
            local_kind.as_deref(),
            local_coords.as_ref(),
            local_roster.as_ref(),
            &self.account_did,
            own_leaf_count,
        )
        .map_err(|err| match err {
            crate::security_policy::LocalLeaveDecisionError::MissingVerifiedState(_) => {
                MLSError::RosterUnverified {
                    conversation_id: canonical_cid.clone(),
                }
            }
            crate::security_policy::LocalLeaveDecisionError::LastAdminCannotLeave => {
                MLSError::InvalidState("LastAdminCannotLeave".into())
            }
            crate::security_policy::LocalLeaveDecisionError::NotActiveParticipant => {
                MLSError::InvalidState(
                    "account is not an active participant in verified local roster".into(),
                )
            }
            crate::security_policy::LocalLeaveDecisionError::UnsupportedConversationKind(kind) => {
                MLSError::Cryptography(format!("unsupported conversationKind `{kind}`"))
            }
        })?;

        match action {
            crate::security_policy::LocalLeaveAction::AlreadyClosed => {
                if !is_locally_closed {
                    self.apply_terminal_close(&canonical_cid, local_coords.as_ref(), None)?;
                }
                return Ok(LeaveConversationOutcome {
                    left_immediately: true,
                    leave_request_id: None,
                    rearchived_messages,
                });
            }
            crate::security_policy::LocalLeaveAction::CloseConversation { conversation_kind } => {
                self.close_conversation_live(
                    &session_token,
                    &canonical_dev_id,
                    &canonical_cid,
                    &conversation_kind,
                )
                .await?;
                return Ok(LeaveConversationOutcome {
                    left_immediately: true,
                    leave_request_id: None,
                    rearchived_messages,
                });
            }
            crate::security_policy::LocalLeaveAction::ZeroLeafLeave => {
                let prior = local_coords.ok_or_else(|| MLSError::RosterUnverified {
                    conversation_id: canonical_cid.clone(),
                })?;
                let prior_sv = prior["stateVersion"].as_i64().unwrap_or(0);
                let request_id = uuid::Uuid::new_v4().to_string();
                let key_id = derive_key_id(signer.public());
                let mut next = prior.clone();
                next["stateVersion"] = json!(prior_sv + 1);
                let zero_body = json!({
                    "$type": "blue.catbird.chat.defs#zeroLeafLeaveBody",
                    "signatureDomain": "CATBIRD-CHAT-LEAVE-ZERO-LEAF\0",
                    "transitionId": request_id,
                    "idempotencyKey": request_id,
                    "actorDid": self.account_did,
                    "actorDeviceId": canonical_dev_id,
                    "keyId": key_id,
                    "authGeneration": auth_gen,
                    "prior": prior,
                    "next": next,
                    "signedAt": chat_wire::now_rfc3339_millis(),
                });
                let answer = self
                    .submit_signed_chat_op(
                        &session_token,
                        &canonical_dev_id,
                        Some(auth_gen),
                        CanonicalOperation::RequestLeave,
                        &zero_body,
                        &signer,
                    )
                    .await?;
                let seq = answer
                    .get("result")
                    .unwrap_or(&answer)
                    .pointer("/entry/seq")
                    .and_then(Value::as_i64);
                self.apply_terminal_close(&canonical_cid, None, seq)?;
                return Ok(LeaveConversationOutcome {
                    left_immediately: true,
                    leave_request_id: None,
                    rearchived_messages,
                });
            }
            crate::security_policy::LocalLeaveAction::DurableLeaveRequest => {}
        }

        let prior = local_coords.ok_or_else(|| MLSError::RosterUnverified {
            conversation_id: canonical_cid.clone(),
        })?;

        // Check `getConversationState` only as a hint for an existing pending leave request ID,
        // accepting it ONLY when local verified storage holds an uncancelled
        // `VerifiedLeaveRequestRecord` for this account and coordinate.
        if let Ok(resp) = self
            .ds_signed_get(
                &session_token,
                &canonical_dev_id,
                "blue.catbird.chat.getConversationState",
                &[
                    ("actorDeviceId", &canonical_dev_id),
                    ("conversationId", &canonical_cid),
                ],
                &signer,
            )
            .await
        {
            let backend = self.require_db_mls()?.backend();
            if let Some(existing_id) = resp
                .get("pendingLeaveRequests")
                .and_then(Value::as_array)
                .and_then(|reqs| {
                    reqs.iter().find_map(|req| {
                        let is_mine =
                            req["requesterDid"].as_str() == Some(self.account_did.as_str());
                        let is_pending = req["status"].as_str() == Some("pending");
                        let candidate_id =
                            req["leaveRequestId"].as_str().filter(|s| !s.is_empty())?;
                        if !is_mine || !is_pending {
                            return None;
                        }
                        let meta_key = crate::security_policy::verified_leave_request_key(
                            &canonical_cid,
                            candidate_id,
                        );
                        let raw = backend.get_account_meta(&meta_key).ok()??;
                        let record: crate::security_policy::VerifiedLeaveRequestRecord =
                            serde_json::from_str(&raw).ok()?;
                        let canon_record_prior = chat_wire::canonicalize_wire_coordinate(
                            &record.prior,
                            Some(&canonical_cid),
                        )
                        .ok()?;
                        crate::security_policy::matches_verified_own_pending_leave(
                            &record,
                            &canonical_cid,
                            candidate_id,
                            &self.account_did,
                            &canon_record_prior,
                            &prior,
                        )
                        .then(|| candidate_id.to_owned())
                    })
                })
            {
                return Ok(LeaveConversationOutcome {
                    left_immediately: false,
                    leave_request_id: Some(existing_id),
                    rearchived_messages,
                });
            }
        }

        let request_id = uuid::Uuid::new_v4().to_string();
        let key_id = derive_key_id(signer.public());
        let leave_body = json!({
            "$type": "blue.catbird.chat.defs#leaveRequestBody",
            "signatureDomain": "CATBIRD-CHAT-LEAVE-REQUEST\0",
            "leaveRequestId": request_id,
            "idempotencyKey": request_id,
            "actorDid": self.account_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": key_id,
            "authGeneration": auth_gen,
            "prior": prior,
            "signedAt": chat_wire::now_rfc3339_millis(),
        });
        let answer = self
            .submit_signed_chat_op(
                &session_token,
                &canonical_dev_id,
                Some(auth_gen),
                CanonicalOperation::RequestLeave,
                &leave_body,
                &signer,
            )
            .await?;
        let res = answer.get("result").unwrap_or(&answer);
        if res
            .get("$type")
            .and_then(Value::as_str)
            .is_some_and(|t| t != "blue.catbird.chat.defs#durableLeaveRequestResult")
        {
            return Err(MLSError::Cryptography(
                "unexpected RequestLeave response variant".into(),
            ));
        }
        if let Some(seq) = res.pointer("/entry/seq").and_then(Value::as_i64) {
            let record = crate::security_policy::VerifiedLeaveRequestRecord {
                conversation_id: canonical_cid.clone(),
                leave_request_id: request_id.clone(),
                requester_did: self.account_did.clone(),
                prior,
                seq,
                cancelled: false,
                issued_at_ms: res
                    .pointer("/entry/sequencerReceipt/issuedAtMs")
                    .and_then(Value::as_i64),
            };
            let meta_key =
                crate::security_policy::verified_leave_request_key(&canonical_cid, &request_id);
            let encoded = serde_json::to_string(&record)?;
            let ts = now_ms();
            self.require_db_mls()?
                .write_tx(|tx| tx.put_account_meta(&meta_key, &encoded, ts))?;
        }
        Ok(LeaveConversationOutcome {
            left_immediately: false,
            leave_request_id: Some(request_id),
            rearchived_messages,
        })
    }

    pub(crate) async fn fulfill_pending_group_leaves_impl(&self) -> Result<u32, MLSError> {
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let open_cids = {
            let backend = self.require_db_mls()?.backend();
            let convos = backend.list_conversations(None, 200)?;
            let mut eligible = Vec::with_capacity(convos.len());
            for convo in convos {
                let Ok(convo_uuid) = uuid_v4(&convo.conversation_id, "conversationId") else {
                    continue;
                };
                let canonical_cid = convo_uuid.hyphenated().to_string();
                if self.is_conversation_closed(&canonical_cid)? {
                    continue;
                }
                let local_kind = backend.get_account_meta(
                    &crate::security_policy::conversation_kind_key(&canonical_cid),
                )?;
                if local_kind.as_deref() != Some("group") {
                    continue;
                }
                let Some(local_coords) = stored_local_coordinates(backend, &canonical_cid)? else {
                    continue;
                };
                if local_coords["lifecycle"].as_str() != Some("active") {
                    continue;
                }
                if stored_roster(backend, &canonical_cid)?.is_none() {
                    continue;
                }
                eligible.push(canonical_cid);
            }
            eligible
        };
        const GET_STATE_NSID: &str = "blue.catbird.chat.getConversationState";
        let total_rooms = open_cids.len();
        if total_rooms > 1 {
            self.warm_service_auth_tokens(&session_token, GET_STATE_NSID, total_rooms)
                .await;
        }
        let remaining_rooms = Rc::new(std::cell::Cell::new(total_rooms));
        let counts: Vec<u32> = stream::iter(open_cids)
            .map(|cid| {
                let session_token = &session_token;
                let canonical_dev_id = &canonical_dev_id;
                let signer = &signer;
                let remaining_rooms = Rc::clone(&remaining_rooms);
                async move {
                    let remaining = remaining_rooms.get().saturating_sub(1);
                    remaining_rooms.set(remaining);
                    let leave_fut = self.fulfill_pending_group_leave_for_conversation(
                        session_token,
                        canonical_dev_id,
                        signer,
                        auth_gen,
                        &cid,
                    );
                    let res = if total_rooms > 1 && remaining > 0 {
                        let (res, _) = futures_util::future::join(
                            leave_fut,
                            self.warm_service_auth_tokens(session_token, GET_STATE_NSID, remaining),
                        )
                        .await;
                        res
                    } else {
                        leave_fut.await
                    };
                    res.unwrap_or(0)
                }
            })
            .buffer_unordered(MAX_CONCURRENT_ROOM_TASKS)
            .collect()
            .await;
        Ok(counts
            .into_iter()
            .fold(0u32, |acc, done| acc.saturating_add(done)))
    }

    pub(crate) async fn fulfill_pending_group_leave_for_conversation(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        conversation_id: &str,
    ) -> Result<u32, MLSError> {
        let _guard = self.room_sync.acquire(conversation_id).await;
        self.fulfill_pending_group_leave_for_conversation_with_state(
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
            conversation_id,
            None,
        )
        .await
    }

    pub(crate) async fn fulfill_pending_group_leave_for_conversation_with_state(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        conversation_id: &str,
        cached_state_resp: Option<Value>,
    ) -> Result<u32, MLSError> {
        let Ok(convo_uuid) = uuid_v4(conversation_id, "conversationId") else {
            return Ok(0);
        };
        let canonical_cid = convo_uuid.hyphenated().to_string();
        if self.is_conversation_closed(&canonical_cid)? {
            return Ok(0);
        }
        let (local_kind, prior, local_roster, convo) = {
            let db = self.require_db_mls()?;
            let backend = db.backend();
            let local_kind = backend.get_account_meta(
                &crate::security_policy::conversation_kind_key(&canonical_cid),
            )?;
            if !matches!(local_kind.as_deref(), Some("group" | "channel")) {
                return Ok(0);
            }
            let Some(local_coords) = stored_local_coordinates(backend, &canonical_cid)? else {
                return Ok(0);
            };
            if local_coords["lifecycle"].as_str() != Some("active") {
                return Ok(0);
            }
            let Some(local_roster) = stored_roster(backend, &canonical_cid)? else {
                return Ok(0);
            };
            let Some(convo) = backend.get_conversation(&canonical_cid)? else {
                return Ok(0);
            };
            (local_kind, local_coords, local_roster, convo)
        };
        let resp = match cached_state_resp {
            Some(resp) => resp,
            None => match self
                .ds_signed_get(
                    session_token,
                    canonical_dev_id,
                    "blue.catbird.chat.getConversationState",
                    &[
                        ("actorDeviceId", canonical_dev_id),
                        ("conversationId", &canonical_cid),
                    ],
                    signer,
                )
                .await
            {
                Ok(resp) => resp,
                Err(_) => return Ok(0),
            },
        };
        let Some(requests) = resp
            .get("pendingLeaveRequests")
            .and_then(Value::as_array)
            .filter(|r| !r.is_empty())
        else {
            return Ok(0);
        };
        let ts = now_ms();
        let mut sorted_reqs: Vec<&Value> = requests.iter().collect();
        sorted_reqs.sort_by_key(|r| r["requestedAt"].as_str());
        let mut chosen: Option<(String, String)> = None;
        for req in sorted_reqs {
            if req["status"].as_str() != Some("pending") {
                continue;
            }
            let Some(requester_did) = req["requesterDid"].as_str() else {
                continue;
            };
            if requester_did == self.account_did {
                continue;
            }
            if let Some(exp_str) = req["expiresAt"].as_str() {
                if let Ok(exp_dt) = chrono::DateTime::parse_from_rfc3339(exp_str) {
                    if exp_dt.timestamp_millis() <= ts {
                        continue;
                    }
                }
            }
            let Ok(req_prior) =
                chat_wire::canonicalize_wire_coordinate(&req["prior"], Some(&canonical_cid))
            else {
                continue;
            };
            if req_prior != prior {
                continue;
            }
            let Some(leave_request_id) = req["leaveRequestId"].as_str().filter(|s| !s.is_empty())
            else {
                continue;
            };
            // Pre-check verified local roster before any `getEntries` fallback network call.
            let Some(req_row) = local_roster.as_object().and_then(|r| r.get(requester_did)) else {
                continue;
            };
            if req_row["status"].as_str() != Some("active") {
                continue;
            }
            if req_row["role"].as_str() == Some("admin") {
                let other_admin =
                    local_roster
                        .as_object()
                        .into_iter()
                        .flatten()
                        .any(|(did, row)| {
                            did != requester_did
                                && row["status"].as_str() == Some("active")
                                && row["role"].as_str() == Some("admin")
                        });
                if !other_admin {
                    continue;
                }
            }
            let leave_session = crate::wasm_client_sync::SyncSessionContext {
                session_token,
                canonical_dev_id,
                signer,
                auth_gen,
            };
            let Ok(Some(record)) = self
                .resolve_verified_prior_leave_request(
                    &leave_session,
                    &convo.sequencer_did,
                    &canonical_cid,
                    leave_request_id,
                    i64::MAX,
                )
                .await
            else {
                continue;
            };
            let Ok(canon_record_prior) =
                chat_wire::canonicalize_wire_coordinate(&record.prior, Some(&canonical_cid))
            else {
                continue;
            };
            if crate::security_policy::validate_outbound_leave_fulfillment_with(
                &crate::security_policy::OutboundLeaveFulfillmentCheck {
                    cid: &canonical_cid,
                    local_conversation_kind: local_kind.as_deref(),
                    local_coords: Some(&prior),
                    stored_roster: Some(&local_roster),
                    own_did: &self.account_did,
                    requester_did,
                    leave_request_id,
                    verified_record: Some(&record),
                    canonical_record_prior: Some(&canon_record_prior),
                },
            )
            .is_ok()
            {
                chosen = Some((leave_request_id.to_owned(), requester_did.to_owned()));
                break;
            }
        }
        let Some((leave_request_id, requester_did)) = chosen else {
            return Ok(0);
        };

        let prior_sv = prior["stateVersion"].as_i64().unwrap_or(0);
        let prior_epoch = prior["epoch"].as_u64().unwrap_or(0);
        let prior_gen = prior["generation"].as_i64().unwrap_or(0);
        let prior_gch = chat_wire::json_bytes(&prior["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior["confirmationTag"])?;

        let outcome = self
            .stage_and_submit_member_removal(
                RemoveMembersCommitParams {
                    conversation_id: &canonical_cid,
                    convo_uuid: &convo_uuid,
                    group_id: &convo.group_id,
                    prior,
                    prior_gen,
                    prior_sv,
                    prior_epoch,
                    prior_gch: &prior_gch,
                    prior_ctag: &prior_ctag,
                    session_token,
                    canonical_dev_id,
                    signer,
                    auth_gen,
                    token_warming: None,
                },
                false,
                |group| {
                    let own_scoped = format!("{}#{canonical_dev_id}", self.account_did);
                    if !group.members().any(|m| {
                        std::str::from_utf8(m.credential.serialized_content())
                            == Ok(own_scoped.as_str())
                    }) {
                        return Ok(None);
                    }
                    let prefix = format!("{requester_did}#");
                    let mut target_leaves = Vec::new();
                    let mut removed_leaves = Vec::new();
                    for m in group.members() {
                        if let Ok(id_str) = std::str::from_utf8(m.credential.serialized_content()) {
                            if let Some(dev_part) = id_str.strip_prefix(&prefix) {
                                target_leaves.push(m.index);
                                removed_leaves.push(json!({
                                    "$type": "blue.catbird.chat.defs#removeLeaf",
                                    "userDid": requester_did,
                                    "deviceId": dev_part,
                                }));
                            }
                        }
                    }
                    if target_leaves.is_empty() {
                        return Ok(None);
                    }
                    Ok(Some((
                        target_leaves,
                        CommitTransitionSpec {
                            body_type: "blue.catbird.chat.defs#leaveCommitFulfillmentBody",
                            signature_domain: "CATBIRD-CHAT-LEAVE-FULFILL-COMMIT\0",
                            manifest: json!({
                                "participantChanges": [{
                                    "$type": "blue.catbird.chat.defs#removeParticipant",
                                    "userDid": requester_did,
                                }],
                                "leafChanges": removed_leaves,
                            }),
                            leave_request_id: Some(leave_request_id),
                            recovery_request_id: None,
                            removed_participant_did: Some(requester_did),
                        },
                    )))
                },
            )
            .await?;
        match outcome {
            MemberRemovalCommitOutcome::NoTargets => Ok(0),
            MemberRemovalCommitOutcome::Submitted(submit_res) => Ok(u32::from(submit_res?)),
        }
    }

    async fn stage_and_submit_member_removal<F>(
        &self,
        params: RemoveMembersCommitParams<'_>,
        missing_group_is_error: bool,
        select_targets: F,
    ) -> Result<MemberRemovalCommitOutcome, MLSError>
    where
        F: FnOnce(
            &MlsGroup,
        ) -> Result<Option<(Vec<LeafNodeIndex>, CommitTransitionSpec)>, MLSError>,
    {
        let transition_uuid = uuid::Uuid::new_v4();
        let transition_id = transition_uuid.to_string();
        let staged_opt = {
            let db = self.require_db_mls()?;
            let backend = db.backend();
            let overlay = KvWriteOverlay::new(backend);
            let inner_opt = {
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
                let Some(mut group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(params.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                else {
                    if missing_group_is_error {
                        return Err(MLSError::group_not_found("missing MlsGroup"));
                    }
                    return Ok(MemberRemovalCommitOutcome::NoTargets);
                };
                match select_targets(&group)? {
                    None => None,
                    Some((target_leaves, spec)) => {
                        let stage_ctx = CommitStageContext {
                            conversation_id: params.conversation_id,
                            convo_uuid: params.convo_uuid,
                            group_id: params.group_id,
                            transition_uuid: &transition_uuid,
                            prior_gen: params.prior_gen,
                            prior_sv: params.prior_sv,
                            prior_epoch: params.prior_epoch,
                            prior_gch: params.prior_gch,
                            prior_ctag: params.prior_ctag,
                        };
                        let staged = stage_mls_commit_in_overlay(
                            backend,
                            &mut group,
                            &provider,
                            &stage_ctx,
                            |group, provider| {
                                let (commit_msg, _, _) = group
                                    .remove_members(provider, params.signer, &target_leaves)
                                    .map_err(|e| {
                                        MLSError::Cryptography(format!("remove_members: {e:?}"))
                                    })?;
                                Ok((commit_msg, None))
                            },
                        )?;
                        Some((staged, spec))
                    }
                }
            };
            inner_opt.map(|inner| (inner, overlay.into_batch()))
        };
        let Some(((staged, spec), kv_batch)) = staged_opt else {
            return Ok(MemberRemovalCommitOutcome::NoTargets);
        };
        let (body, pending) = build_commit_transition_envelope(CommitEnvelopeParams {
            conversation_id: params.conversation_id,
            transition_id,
            group_id: params.group_id,
            prior_gen: params.prior_gen,
            prior_sv: params.prior_sv,
            prior: params.prior,
            actor_did: &self.account_did,
            actor_device_id: params.canonical_dev_id,
            signer_public_key: params.signer.public(),
            auth_gen: params.auth_gen,
            staged,
            kv_batch,
            spec,
        })?;
        let submit_fut = self.submit_own_commit(
            params.session_token,
            params.canonical_dev_id,
            params.auth_gen,
            params.signer,
            &body,
            pending,
        );
        let submit_res = if let Some(warming) = params.token_warming {
            let remaining = warming.remaining_commits.get().saturating_sub(1);
            warming.remaining_commits.set(remaining);
            if warming.estimated_commits > 1 && remaining > 0 {
                let (res, _) = futures_util::future::join(
                    submit_fut,
                    self.warm_service_auth_tokens(params.session_token, warming.nsid, remaining),
                )
                .await;
                res
            } else {
                submit_fut.await
            }
        } else {
            submit_fut.await
        };
        Ok(MemberRemovalCommitOutcome::Submitted(submit_res))
    }

    /// Remove a specific revoked own-account device leaf (`{account_did}#{target_device_id}`) from
    /// every active local MLS group without removing the account participant.
    pub(crate) async fn remove_specific_device_from_active_groups_impl(
        &self,
        target_device_id: &str,
    ) -> Result<u32, MLSError> {
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let target_scoped = format!("{}#{target_device_id}", self.account_did);
        let convos = self
            .require_db_mls()?
            .backend()
            .list_conversations(None, 200)?;
        const SUBMIT_TRANSITION_NSID: &str = "blue.catbird.chat.submitTransition";
        let mut estimated_commits = 0usize;
        let mut cids = Vec::with_capacity(convos.len());
        for convo in convos {
            if !self.is_conversation_closed(&convo.conversation_id)?
                && self
                    .cached_epoch_roster(&convo.group_id, convo.epoch)
                    .is_ok_and(|roster| {
                        roster
                            .leaves
                            .iter()
                            .any(|(did, leaf)| did == &self.account_did && leaf == target_device_id)
                    })
            {
                estimated_commits += 1;
            }
            cids.push(convo.conversation_id);
        }
        if estimated_commits > 1 {
            self.warm_service_auth_tokens(
                &session_token,
                SUBMIT_TRANSITION_NSID,
                estimated_commits,
            )
            .await;
        }
        let remaining_commits = Rc::new(std::cell::Cell::new(estimated_commits));
        let results: Vec<Result<bool, MLSError>> = stream::iter(cids)
            .map(|cid| {
                let session_token = &session_token;
                let canonical_dev_id = &canonical_dev_id;
                let signer = &signer;
                let target_scoped = &target_scoped;
                let remaining_commits = Rc::clone(&remaining_commits);
                async move {
                    let _guard = self.room_sync.acquire(&cid).await;
                    let Some(convo) = self.require_db_mls()?.backend().get_conversation(&cid)?
                    else {
                        return Ok(false);
                    };
                    if self.is_conversation_closed(&cid)? {
                        return Ok(false);
                    }
                    let Ok(convo_uuid) = uuid_v4(&cid, "conversationId") else {
                        return Ok(false);
                    };
                    let Ok(prior) = self.load_or_build_conversation_coords(&cid) else {
                        return Ok(false);
                    };
                    let prior_sv = prior["stateVersion"].as_i64().unwrap_or(0);
                    let prior_epoch = prior["epoch"].as_u64().unwrap_or(0);
                    let prior_gen = prior["generation"].as_i64().unwrap_or(0);
                    let (Ok(prior_gch), Ok(prior_ctag)) = (
                        chat_wire::json_bytes(&prior["groupContextHash"]),
                        chat_wire::json_bytes(&prior["confirmationTag"]),
                    ) else {
                        return Ok(false);
                    };
                    let outcome = self
                        .stage_and_submit_member_removal(
                            RemoveMembersCommitParams {
                                conversation_id: &cid,
                                convo_uuid: &convo_uuid,
                                group_id: &convo.group_id,
                                prior,
                                prior_gen,
                                prior_sv,
                                prior_epoch,
                                prior_gch: &prior_gch,
                                prior_ctag: &prior_ctag,
                                session_token,
                                canonical_dev_id,
                                signer,
                                auth_gen,
                                token_warming: Some(SubmitTokenWarming {
                                    nsid: SUBMIT_TRANSITION_NSID,
                                    estimated_commits,
                                    remaining_commits: remaining_commits.as_ref(),
                                }),
                            },
                            false,
                            |group| {
                                let mut target_leaves = Vec::new();
                                let mut removed_leaves = Vec::new();
                                for m in group.members() {
                                    if std::str::from_utf8(m.credential.serialized_content())
                                        == Ok(target_scoped.as_str())
                                    {
                                        target_leaves.push(m.index);
                                        removed_leaves.push(json!({
                                            "$type": "blue.catbird.chat.defs#removeLeaf",
                                            "userDid": self.account_did,
                                            "deviceId": target_device_id,
                                        }));
                                    }
                                }
                                if target_leaves.is_empty() {
                                    return Ok(None);
                                }
                                Ok(Some((
                                    target_leaves,
                                    CommitTransitionSpec {
                                        body_type: "blue.catbird.chat.defs#commitTransitionBody",
                                        signature_domain: "CATBIRD-CHAT-COMMIT\0",
                                        manifest: json!({
                                            "participantChanges": [],
                                            "leafChanges": removed_leaves,
                                        }),
                                        leave_request_id: None,
                                        recovery_request_id: None,
                                        removed_participant_did: None,
                                    },
                                )))
                            },
                        )
                        .await?;
                    match outcome {
                        MemberRemovalCommitOutcome::NoTargets => Ok(false),
                        MemberRemovalCommitOutcome::Submitted(submit_res) => Ok(submit_res.is_ok()),
                    }
                }
            })
            .buffer_unordered(MAX_CONCURRENT_ROOM_TASKS)
            .collect()
            .await;
        let mut updated = 0u32;
        for res in results {
            if res? {
                updated = updated.saturating_add(1);
            }
        }
        Ok(updated)
    }
}

/// Match an own-device entry (`status == "active"` or `"pending_approval"`) under `(device_id, pub_key)`,
/// mirroring `chat_wire::own_active_device` widened for Wave-2 `pending_approval` devices.
fn own_enrolled_device_entry<'a>(
    devices: &'a Value,
    canonical_device_id: &str,
    pub_key: &[u8],
) -> Option<&'a Value> {
    devices["items"].as_array()?.iter().find(|item| {
        let dev = item.get("device").unwrap_or(item);
        let status = dev["status"].as_str().unwrap_or("");
        dev["deviceId"].as_str() == Some(canonical_device_id)
            && chat_wire::json_bytes(&dev["signaturePublicKey"])
                .ok()
                .as_deref()
                == Some(pub_key)
            && matches!(status, "active" | "pending_approval")
    })
}

/// Build the serialized display and canonical Labyrinth frame JSON for a typed reaction payload.
pub(crate) fn canonical_reaction_frame(
    target_message_id: &str,
    emoji: &str,
    action: &str,
) -> Result<(String, String), MLSError> {
    let trimmed_target = target_message_id.trim();
    if trimmed_target.is_empty() {
        return Err(MLSError::invalid_input("targetMessageId must not be empty"));
    }
    let trimmed_emoji = emoji.trim();
    if trimmed_emoji.is_empty() {
        return Err(MLSError::invalid_input("emoji must not be empty"));
    }
    let reaction_action = match action.trim().to_ascii_lowercase().as_str() {
        "add" => ReactionAction::Add,
        "remove" => ReactionAction::Remove,
        other => {
            return Err(MLSError::invalid_input(format!(
                "unsupported reaction action: {other}"
            )));
        }
    };
    let payload = MLSMessagePayload::reaction(trimmed_target, trimmed_emoji, reaction_action);
    let display_json = serde_json::to_string(&payload)
        .map_err(|e| MLSError::Internal(format!("serialize reaction payload: {e}")))?;
    let frame_json = chat_wire::canonical_labyrinth_frame_json(&display_json);
    Ok((display_json, frame_json))
}

/// Build the serialized display and canonical Labyrinth frame JSON for a typed edit payload.
pub(crate) fn canonical_edit_frame(
    target_message_id: &str,
    target_seq: Option<u64>,
    replacement_text: &str,
) -> Result<(String, String), MLSError> {
    let display_json = crate::interaction_wire::canonical_edit_frame_json(
        target_message_id,
        target_seq,
        replacement_text,
    )
    .map_err(|e| MLSError::invalid_input(e.to_string()))?;
    let frame_json = chat_wire::canonical_labyrinth_frame_json(&display_json);
    Ok((display_json, frame_json))
}

/// Build the serialized display and canonical Labyrinth frame JSON for a typed tombstone payload.
pub(crate) fn canonical_tombstone_frame(
    target_message_id: &str,
    target_seq: Option<u64>,
) -> Result<(String, String), MLSError> {
    let display_json =
        crate::interaction_wire::canonical_tombstone_frame_json(target_message_id, target_seq)
            .map_err(|e| MLSError::invalid_input(e.to_string()))?;
    let frame_json = chat_wire::canonical_labyrinth_frame_json(&display_json);
    Ok((display_json, frame_json))
}

/// Root DIDs of `group`'s members (credential `did#device`), sorted and unique: the send- or
/// receive-time MLS roster a queued archive item carries.
pub(crate) fn member_root_dids(group: &MlsGroup) -> Result<Vec<String>, MLSError> {
    let mut dids = std::collections::BTreeSet::new();
    for member in group.members() {
        let identity = std::str::from_utf8(member.credential.serialized_content())
            .map_err(|_| MLSError::Cryptography("non-UTF8 member credential".into()))?;
        let (did, _) = identity
            .split_once('#')
            .filter(|(did, device)| did.starts_with("did:") && !device.is_empty())
            .ok_or_else(|| MLSError::Cryptography("unscoped member credential".into()))?;
        dids.insert(did.to_owned());
    }
    Ok(dids.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use catbird_mls::MLSMessageType;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn canonical_reaction_frame_serializes_typed_add_and_remove_without_text_wrapper() {
        let target_id = "032abf74-1111-4222-8333-444455556666";

        for (action_str, expected_action) in [
            ("add", ReactionAction::Add),
            ("remove", ReactionAction::Remove),
        ] {
            let (display_json, frame_json) =
                canonical_reaction_frame(target_id, "❤️", action_str).unwrap();
            assert_eq!(display_json, frame_json);

            let raw: Value = serde_json::from_str(&frame_json).unwrap();
            assert_eq!(raw["version"], 1);
            assert_eq!(raw["messageType"], "reaction");
            assert!(
                raw.get("text").is_none(),
                "reaction frame must not be wrapped in an outer text envelope"
            );
            assert_eq!(raw["reaction"]["messageId"], target_id);
            assert_eq!(raw["reaction"]["emoji"], "❤️");
            assert_eq!(raw["reaction"]["action"], action_str);

            let decoded: MLSMessagePayload = serde_json::from_str(&frame_json).unwrap();
            assert_eq!(decoded.version, 1);
            assert_eq!(decoded.message_type, MLSMessageType::Reaction);
            assert!(decoded.text.is_none());
            let reaction = decoded.reaction.expect("reaction payload present");
            assert_eq!(reaction.message_id, target_id);
            assert_eq!(reaction.emoji, "❤️");
            assert_eq!(reaction.action, expected_action);
        }
    }

    #[wasm_bindgen_test]
    fn canonical_reaction_frame_rejects_invalid_actions_and_empty_fields() {
        let target_id = "032abf74-1111-4222-8333-444455556666";
        assert!(canonical_reaction_frame(target_id, "👍", "").is_err());
        assert!(canonical_reaction_frame(target_id, "👍", "toggle").is_err());
        assert!(canonical_reaction_frame(target_id, "👍", "unknown").is_err());
        assert!(canonical_reaction_frame("   ", "👍", "add").is_err());
        assert!(canonical_reaction_frame(target_id, "   ", "add").is_err());
    }

    #[wasm_bindgen_test]
    fn canonical_labyrinth_frame_for_text_keeps_wrapping_non_text_json() {
        let raw_json = r#"{"messageType":"reaction","reaction":{"messageId":"m1","emoji":"❤️","action":"add"}}"#;
        let (display_json, frame_json) = canonical_labyrinth_frame_for_text(raw_json);
        let display: Value = serde_json::from_str(&display_json).unwrap();
        let frame: Value = serde_json::from_str(&frame_json).unwrap();
        assert_eq!(display["text"], raw_json);
        assert_eq!(frame["messageType"], "text");
        assert_eq!(frame["text"], raw_json);
    }

    #[wasm_bindgen_test]
    fn canonical_labyrinth_frame_for_text_preserves_json_looking_text_as_text() {
        let (plain_display, plain_frame) = canonical_labyrinth_frame_for_text("hello");
        assert_eq!(
            serde_json::from_str::<Value>(&plain_display).unwrap()["text"],
            "hello"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&plain_frame).unwrap()["text"],
            "hello"
        );

        let unversioned_reaction = r#"{"messageType":"reaction","reaction":{"messageId":"m-1","emoji":"❤️","action":"add"}}"#;
        // Direct decode through the pinned payload decoder rejects unversioned reaction JSON
        // because `MLSMessagePayload` requires `version`, while versioned reaction JSON decodes
        // as `MLSMessageType::Reaction`.
        assert!(MLSMessagePayload::decode(unversioned_reaction.as_bytes()).is_err());
        let versioned_reaction = r#"{"version":1,"messageType":"reaction","reaction":{"messageId":"m-1","emoji":"❤️","action":"add"}}"#;
        let decoded_versioned = MLSMessagePayload::decode(versioned_reaction.as_bytes())
            .expect("versioned reaction JSON decodes");
        assert_eq!(decoded_versioned.version, 1);
        assert_eq!(decoded_versioned.message_type, MLSMessageType::Reaction);
        assert_eq!(
            decoded_versioned
                .reaction
                .as_ref()
                .map(|r| (r.message_id.as_str(), r.emoji.as_str())),
            Some(("m-1", "❤️"))
        );

        for raw_json in [r#"{"foo":"bar"}"#, unversioned_reaction, versioned_reaction] {
            let (display, frame) = canonical_labyrinth_frame_for_text(raw_json);
            let display_val: Value = serde_json::from_str(&display).unwrap();
            let frame_val: Value = serde_json::from_str(&frame).unwrap();
            assert_eq!(display_val["text"], raw_json);
            assert_eq!(frame_val["messageType"], "text");
            assert_eq!(frame_val["text"], raw_json);

            // Round-trip the canonical frame through the pinned payload decoder: JSON-looking
            // ordinary text (including Catmos's unversioned reaction JSON) stays `Text`.
            let decoded = MLSMessagePayload::decode(frame.as_bytes())
                .expect("canonical frame decodes via MLSMessagePayload");
            assert_eq!(decoded.version, 1);
            assert_eq!(decoded.message_type, MLSMessageType::Text);
            assert_eq!(decoded.text.as_deref(), Some(raw_json));
            assert!(decoded.reaction.is_none());
        }
    }

    #[wasm_bindgen_test]
    fn publish_typing_projects_and_signs_canonical_request() {
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).expect("ed25519 signer");
        let key_id = derive_key_id(signer.public());
        let convo_id = "11111111-1111-4111-8111-111111111111";
        let device_id = "22222222-2222-4222-8222-222222222222";
        let typing_id = "33333333-3333-4333-8333-333333333333";
        let bytes32 = STANDARD.encode([0x11u8; 32]);
        let coords = json!({
            "conversationId": convo_id,
            "generation": 0,
            "stateVersion": 1,
            "groupId": { "$bytes": bytes32 },
            "epoch": 0,
            "groupContextHash": { "$bytes": bytes32 },
            "confirmationTag": { "$bytes": bytes32 },
            "lifecycle": "active",
        });
        let body =
            crate::interaction_wire::build_typing_body(crate::interaction_wire::TypingBodyParams {
                typing_id,
                actor_did: "did:plc:alice",
                actor_device_id: device_id,
                key_id: &key_id,
                auth_generation: 1,
                coordinates: coords,
                is_typing: true,
                signed_at: "2026-12-27T12:00:00.000Z",
            });
        let prepared = chat_wire::sign_clean_chat_mutation(
            "did:plc:alice",
            device_id,
            Some(1),
            CanonicalOperation::PublishTyping,
            &body,
            &signer,
        )
        .expect("sign publishTyping");
        assert_eq!(prepared.path, "/xrpc/blue.catbird.chat.publishTyping");
        let wire: Value =
            serde_json::from_slice(prepared.body.as_deref().expect("body bytes")).expect("json");
        assert_eq!(
            wire["signedRequest"]["body"]["$type"],
            "blue.catbird.chat.defs#typingBody"
        );
        assert_eq!(wire["signedRequest"]["body"]["isTyping"], true);
        assert!(wire["signedRequest"]["signature"].as_str().is_some());
    }

    fn sample_staged_commit(welcome_bytes: Option<Vec<u8>>) -> StagedMlsCommit {
        StagedMlsCommit {
            commit_aad_val: json!({
                "protocolVersion": "1",
                "conversationId": STANDARD.encode([0x11u8; 16]),
                "generation": 2,
                "transitionId": STANDARD.encode([0x22u8; 16]),
                "prior": {
                    "confirmationTag": { "$bytes": STANDARD.encode([0x33u8; 32]) },
                    "conversationId": STANDARD.encode([0x11u8; 16]),
                    "epoch": 4,
                    "generation": 2,
                    "groupContextHash": { "$bytes": STANDARD.encode([0x44u8; 32]) },
                    "groupId": { "$bytes": STANDARD.encode(b"group-id-bytes") },
                    "stateVersion": 7,
                },
            }),
            commit_bytes: b"serialized-mls-commit".to_vec(),
            welcome_bytes,
            next_epoch: 5,
            next_gch: [0x55u8; 32],
            next_ctag: vec![0x66u8; 32],
            carried_snap: json!({
                "metadataVersion": 3,
                "ciphertext": { "$bytes": STANDARD.encode(b"enc-meta") },
            }),
        }
    }

    fn sample_prior_coords(cid: &str, group_id: &[u8]) -> Value {
        json!({
            "confirmationTag": { "$bytes": STANDARD.encode([0x33u8; 32]) },
            "conversationId": cid,
            "epoch": 4,
            "generation": 2,
            "groupContextHash": { "$bytes": STANDARD.encode([0x44u8; 32]) },
            "groupId": { "$bytes": STANDARD.encode(group_id) },
            "lifecycle": "active",
            "stateVersion": 7,
        })
    }

    #[wasm_bindgen_test]
    fn commit_transition_envelope_canonicalizes_next_and_matches_wire_format() {
        let cid = "550e8400-e29b-41d4-a716-446655440000";
        let transition_id = "660e8400-e29b-41d4-a716-446655440001";
        let group_id = b"group-id-bytes";
        let signer_pub = [0x99u8; 32];
        let signed_at = "2026-12-28T01:02:03.456Z";
        let prior = sample_prior_coords(cid, group_id);
        let staged = sample_staged_commit(None);
        let expected_sha256: [u8; 32] = Sha256::digest(&staged.commit_bytes).into();
        let expected_next = chat_wire::canonicalize_wire_coordinate(
            &json!({
                "conversationId": cid,
                "generation": 2,
                "stateVersion": 8,
                "groupId": { "$bytes": STANDARD.encode(group_id) },
                "epoch": 5,
                "groupContextHash": { "$bytes": STANDARD.encode(staged.next_gch) },
                "confirmationTag": { "$bytes": STANDARD.encode(&staged.next_ctag) },
                "lifecycle": "active",
            }),
            None,
        )
        .unwrap();
        let manifest = json!({
            "participantChanges": [],
            "leafChanges": [{
                "$type": "blue.catbird.chat.defs#removeLeaf",
                "userDid": "did:plc:bob",
                "deviceId": "dev-bob-1",
            }],
        });

        let (body, pending) = build_commit_transition_envelope_at(
            CommitEnvelopeParams {
                conversation_id: cid,
                transition_id: transition_id.to_string(),
                group_id,
                prior_gen: 2,
                prior_sv: 7,
                prior: prior.clone(),
                actor_did: "did:plc:alice",
                actor_device_id: "dev-alice-1",
                signer_public_key: &signer_pub,
                auth_gen: 3,
                staged: sample_staged_commit(None),
                kv_batch: KvWriteBatch::default(),
                spec: CommitTransitionSpec {
                    body_type: "blue.catbird.chat.defs#commitTransitionBody",
                    signature_domain: "CATBIRD-CHAT-COMMIT\0",
                    manifest: manifest.clone(),
                    leave_request_id: None,
                    recovery_request_id: None,
                    removed_participant_did: Some("did:plc:bob".to_string()),
                },
            },
            signed_at.to_string(),
        )
        .unwrap();

        assert_eq!(pending.conversation_id, cid);
        assert_eq!(pending.transition_id, transition_id);
        assert_eq!(pending.commit_sha256, expected_sha256);
        assert_eq!(pending.prior, prior);
        assert_eq!(pending.next, expected_next);
        assert_eq!(
            pending.next,
            chat_wire::canonicalize_wire_coordinate(&pending.next, None).unwrap()
        );
        assert_eq!(
            pending.removed_participant_did.as_deref(),
            Some("did:plc:bob")
        );

        assert_eq!(
            body,
            json!({
                "$type": "blue.catbird.chat.defs#commitTransitionBody",
                "signatureDomain": "CATBIRD-CHAT-COMMIT\0",
                "transitionId": transition_id,
                "idempotencyKey": transition_id,
                "actorDid": "did:plc:alice",
                "actorDeviceId": "dev-alice-1",
                "keyId": derive_key_id(&signer_pub),
                "authGeneration": 3,
                "signedAt": signed_at,
                "prior": prior,
                "next": expected_next,
                "aad": staged.commit_aad_val,
                "manifest": manifest,
                "commit": {
                    "framing": "mlsMessage",
                    "contentType": "publicMessageCommit",
                    "bytes": { "$bytes": STANDARD.encode(&staged.commit_bytes) },
                    "sha256": STANDARD.encode(expected_sha256),
                },
                "metadataSnapshot": staged.carried_snap,
            })
        );
        assert!(body.get("leaveRequestId").is_none());
        assert!(body.get("recoveryRequestId").is_none());
    }

    #[wasm_bindgen_test]
    fn leave_fulfillment_envelope_matches_wire_format_and_canonicalizes_next() {
        let cid = "550e8400-e29b-41d4-a716-446655440000";
        let transition_id = "660e8400-e29b-41d4-a716-446655440002";
        let group_id = b"group-id-bytes";
        let signer_pub = [0x88u8; 32];
        let signed_at = "2026-12-28T01:02:03.456Z";
        let prior = sample_prior_coords(cid, group_id);
        let staged = sample_staged_commit(None);
        let expected_sha256: [u8; 32] = Sha256::digest(&staged.commit_bytes).into();
        let expected_next = chat_wire::canonicalize_wire_coordinate(
            &json!({
                "conversationId": cid,
                "generation": 2,
                "stateVersion": 8,
                "groupId": { "$bytes": STANDARD.encode(group_id) },
                "epoch": 5,
                "groupContextHash": { "$bytes": STANDARD.encode(staged.next_gch) },
                "confirmationTag": { "$bytes": STANDARD.encode(&staged.next_ctag) },
                "lifecycle": "active",
            }),
            None,
        )
        .unwrap();
        let manifest = json!({
            "participantChanges": [{
                "$type": "blue.catbird.chat.defs#removeParticipant",
                "userDid": "did:plc:carol",
            }],
            "leafChanges": [{
                "$type": "blue.catbird.chat.defs#removeLeaf",
                "userDid": "did:plc:carol",
                "deviceId": "dev-carol-1",
            }],
        });

        let (body, pending) = build_commit_transition_envelope_at(
            CommitEnvelopeParams {
                conversation_id: cid,
                transition_id: transition_id.to_string(),
                group_id,
                prior_gen: 2,
                prior_sv: 7,
                prior: prior.clone(),
                actor_did: "did:plc:alice",
                actor_device_id: "dev-alice-1",
                signer_public_key: &signer_pub,
                auth_gen: 4,
                staged: sample_staged_commit(None),
                kv_batch: KvWriteBatch::default(),
                spec: CommitTransitionSpec {
                    body_type: "blue.catbird.chat.defs#leaveCommitFulfillmentBody",
                    signature_domain: "CATBIRD-CHAT-LEAVE-FULFILL-COMMIT\0",
                    manifest: manifest.clone(),
                    leave_request_id: Some("leave-req-42".to_string()),
                    recovery_request_id: None,
                    removed_participant_did: Some("did:plc:carol".to_string()),
                },
            },
            signed_at.to_string(),
        )
        .unwrap();

        assert_eq!(pending.next, expected_next);
        assert_eq!(
            pending.removed_participant_did.as_deref(),
            Some("did:plc:carol")
        );
        assert_eq!(
            body,
            json!({
                "$type": "blue.catbird.chat.defs#leaveCommitFulfillmentBody",
                "signatureDomain": "CATBIRD-CHAT-LEAVE-FULFILL-COMMIT\0",
                "transitionId": transition_id,
                "idempotencyKey": transition_id,
                "leaveRequestId": "leave-req-42",
                "actorDid": "did:plc:alice",
                "actorDeviceId": "dev-alice-1",
                "keyId": derive_key_id(&signer_pub),
                "authGeneration": 4,
                "signedAt": signed_at,
                "prior": prior,
                "next": expected_next,
                "aad": staged.commit_aad_val,
                "manifest": manifest,
                "commit": {
                    "framing": "mlsMessage",
                    "contentType": "publicMessageCommit",
                    "bytes": { "$bytes": STANDARD.encode(&staged.commit_bytes) },
                    "sha256": STANDARD.encode(expected_sha256),
                },
                "metadataSnapshot": staged.carried_snap,
            })
        );
        assert!(body.get("recoveryRequestId").is_none());
    }

    #[wasm_bindgen_test]
    fn leaf_recovery_envelope_matches_wire_format_and_canonicalizes_next() {
        let cid = "550e8400-e29b-41d4-a716-446655440000";
        let transition_id = "660e8400-e29b-41d4-a716-446655440003";
        let group_id = b"group-id-bytes";
        let signer_pub = [0x77u8; 32];
        let signed_at = "2026-12-28T01:02:03.456Z";
        let prior = sample_prior_coords(cid, group_id);
        let welcome_bytes = b"serialized-mls-welcome".to_vec();
        let staged = sample_staged_commit(Some(welcome_bytes.clone()));
        let expected_sha256: [u8; 32] = Sha256::digest(&staged.commit_bytes).into();
        let expected_next = chat_wire::canonicalize_wire_coordinate(
            &json!({
                "conversationId": cid,
                "generation": 2,
                "stateVersion": 8,
                "groupId": { "$bytes": STANDARD.encode(group_id) },
                "epoch": 5,
                "groupContextHash": { "$bytes": STANDARD.encode(staged.next_gch) },
                "confirmationTag": { "$bytes": STANDARD.encode(&staged.next_ctag) },
                "lifecycle": "active",
            }),
            None,
        )
        .unwrap();
        let manifest = json!({
            "participantChanges": [],
            "leafChanges": [{
                "$type": "blue.catbird.chat.defs#addLeaf",
                "userDid": "did:plc:dave",
                "deviceId": "dev-dave-2",
            }],
            "leafRecoveryRequestId": "rec-req-99",
            "welcomeBundle": {
                "welcomeId": "welcome-id-1",
                "framing": "mlsMessage",
                "contentType": "welcome",
                "opaqueWelcome": { "$bytes": STANDARD.encode(&welcome_bytes) },
                "sha256": STANDARD.encode(Sha256::digest(&welcome_bytes)),
                "deliveries": [{
                    "recipientDid": "did:plc:dave",
                    "recipientDeviceId": "dev-dave-2",
                    "provenance": {
                        "recoveryRequestId": "rec-req-99",
                        "keyPackageRef": { "$bytes": STANDARD.encode(b"kp-ref") },
                    }
                }]
            }
        });

        let (body, pending) = build_commit_transition_envelope_at(
            CommitEnvelopeParams {
                conversation_id: cid,
                transition_id: transition_id.to_string(),
                group_id,
                prior_gen: 2,
                prior_sv: 7,
                prior: prior.clone(),
                actor_did: "did:plc:alice",
                actor_device_id: "dev-alice-1",
                signer_public_key: &signer_pub,
                auth_gen: 5,
                staged: sample_staged_commit(Some(welcome_bytes)),
                kv_batch: KvWriteBatch::default(),
                spec: CommitTransitionSpec {
                    body_type: "blue.catbird.chat.defs#leafRecoveryFulfillmentBody",
                    signature_domain: "CATBIRD-CHAT-LEAF-RECOVERY-FULFILL\0",
                    manifest: manifest.clone(),
                    leave_request_id: None,
                    recovery_request_id: Some("rec-req-99".to_string()),
                    removed_participant_did: None,
                },
            },
            signed_at.to_string(),
        )
        .unwrap();

        assert_eq!(pending.next, expected_next);
        assert_eq!(pending.removed_participant_did, None);
        assert_eq!(
            body,
            json!({
                "$type": "blue.catbird.chat.defs#leafRecoveryFulfillmentBody",
                "signatureDomain": "CATBIRD-CHAT-LEAF-RECOVERY-FULFILL\0",
                "transitionId": transition_id,
                "recoveryRequestId": "rec-req-99",
                "idempotencyKey": transition_id,
                "actorDid": "did:plc:alice",
                "actorDeviceId": "dev-alice-1",
                "keyId": derive_key_id(&signer_pub),
                "authGeneration": 5,
                "signedAt": signed_at,
                "prior": prior,
                "next": expected_next,
                "aad": staged.commit_aad_val,
                "manifest": manifest,
                "commit": {
                    "framing": "mlsMessage",
                    "contentType": "publicMessageCommit",
                    "bytes": { "$bytes": STANDARD.encode(&staged.commit_bytes) },
                    "sha256": STANDARD.encode(expected_sha256),
                },
                "metadataSnapshot": staged.carried_snap,
            })
        );
        assert!(body.get("leaveRequestId").is_none());
    }
}

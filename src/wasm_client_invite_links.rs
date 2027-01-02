//! First-class zero-trust group invite link & join-request browser WASM operations
//! (`D1`, `I14`, `O8`, `O13`, `CHAT_PROTOCOL §12`).
//!
//! Mirrors `catbird_mls::client::live_invite_links` 1-to-1 for `WasmMlsClient`, keeping all
//! network calls strictly outside `WasmAccountDb::write_tx` (`I6`) and submitting all
//! authenticated requests strictly to the caller's home delivery service (`D1`).

use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures_util::stream::{self, StreamExt};
use openmls::prelude::tls_codec::Serialize as _;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use wasm_bindgen::prelude::*;

use catbird_mls::canonical_transport::{derive_key_id, CanonicalOperation};
use catbird_mls::chat_v2::ids::{BareDid, CanonicalTimestamp, CanonicalUuid};
use catbird_mls::chat_v2::transcript::SignedMutationKind;
use catbird_mls::client::invite_link::{
    self, AdminInviteLinkSecretRecord, InviteLinkMode, InviteLinkPreviewPlaintext,
    InviteLinkProofInput, InviteLinkUrlPayload, VerifiedActiveInviteLink,
};
use catbird_mls::client::{
    chat_wire, parse_invite_link_url, CreateInviteLinkInput, InviteLinkInfo, InviteLinkModeDto,
    InviteLinkPreviewInfo, JoinRequestInfo, OwnJoinRequestInfo, RedeemInviteLinkOutcomeDto,
    RedeemInviteLinkResult, ResolveJoinRequestResult,
};
use catbird_mls::storage::driver_wasm::WasmSqlBackend;
use catbird_mls::storage::{ConversationRow, OpenMlsKvProvider, OpenMlsKvStorage};
use catbird_mls::MLSError;

use crate::protocol::CIPHERSUITE;
use crate::wasm_client::{mls_to_js_err, now_ms, now_secs, WasmMlsClient};
use crate::wasm_client_group_creation::http_refusal;
use crate::wasm_client_sync::{
    apply_verified_invite_admission, store_invite_links, stored_invite_links,
    stored_local_coordinates, stored_roster, verify_own_entry_answer, SignedChatSubmission,
    MAX_CONCURRENT_PEER_VERIFICATIONS,
};
use crate::wasm_util::{random_array, to_js_val};

const INVITE_JOIN_KP_LIFETIME_SECS: u64 = 29 * 86_400;
const PENDING_INVITE_SECRET_UPLOADS: &str = "pending_invite_secret_uploads";
const MAX_INVITE_PREVIEW_RESPONSE_BYTES: usize = 64 * 1024;

fn validate_did_web_preview_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') || host == "localhost" {
        return false;
    }
    let labels: Vec<_> = host.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label.is_ascii()
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        })
    {
        return false;
    }
    let tld = labels.last().unwrap();
    !tld.as_bytes()[0].is_ascii_digit()
        && !matches!(
            *tld,
            "alt"
                | "arpa"
                | "example"
                | "internal"
                | "invalid"
                | "local"
                | "localhost"
                | "onion"
                | "test"
        )
}

fn preview_invite_link_url(
    ds_base: &str,
    invite_link_id: &str,
    sequencer_did: &str,
) -> Result<String, MLSError> {
    if !ds_base.is_empty() {
        return Ok(format!(
            "{ds_base}/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}&sequencerDid={}",
            chat_wire::urlencode_form_component(invite_link_id),
            chat_wire::urlencode_form_component(sequencer_did),
        ));
    }
    if let Some(host) = sequencer_did.strip_prefix("did:web:") {
        if !validate_did_web_preview_hostname(host) {
            return Err(MLSError::invalid_input(format!(
                "invalid did:web sequencer host for invite link preview: {sequencer_did}"
            )));
        }
        return Ok(format!(
            "https://{host}/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}",
            chat_wire::urlencode_form_component(invite_link_id),
        ));
    }
    Err(MLSError::invalid_input(
        "home_ds_endpoint is required to preview a did:plc sequencer invite link",
    ))
}

pub(crate) fn secret_matches_verified_link(
    rec: &AdminInviteLinkSecretRecord,
    cid: &str,
    verified: &VerifiedActiveInviteLink,
) -> bool {
    if rec.conversation_id != cid || rec.invite_link_id != verified.invite_link_id {
        return false;
    }
    let Ok(secret) = rec.invite_secret_bytes() else {
        return false;
    };
    invite_link::derive_invite_link_keys(&secret).public_key == verified.invite_public_key
}

fn verified_active_link_for_view<'a>(
    view: &Value,
    cid: &str,
    table: &'a invite_link::VerifiedInviteLinkTable,
) -> Option<&'a VerifiedActiveInviteLink> {
    if view["status"].as_str() != Some("active") || view["conversationId"].as_str() != Some(cid) {
        return None;
    }
    let id = view["inviteLinkId"].as_str()?;
    let verified = table.active.get(id)?;
    let view_pk = chat_wire::json_bytes(&view["invitePublicKey"]).ok()?;
    (view_pk.as_slice() == verified.invite_public_key).then_some(verified)
}

pub(crate) fn parse_and_verify_redeem_join_request_view(
    cid: &str,
    join_request_view: &Value,
    verified_body: &Value,
    kp_ref: [u8; 32],
    request_digest: [u8; 32],
) -> Result<JoinRequestInfo, MLSError> {
    invite_link::verify_join_request_view_binding(cid, join_request_view, verified_body, kp_ref)?;
    if let Some(raw_digest) = join_request_view
        .get("redemptionDigest")
        .filter(|v| !v.is_null())
    {
        let view_digest = chat_wire::json_bytes(raw_digest)?;
        if view_digest.as_slice() != request_digest {
            return Err(MLSError::Cryptography(
                "O8: redeemInviteLink joinRequest redemptionDigest mismatch".into(),
            ));
        }
    }
    parse_join_request_view(join_request_view, true)
}

fn pending_invite_secret_uploads(tx: &impl WasmSqlBackend) -> Result<BTreeSet<String>, MLSError> {
    let Some(raw) = tx.get_account_meta(PENDING_INVITE_SECRET_UPLOADS)? else {
        return Ok(BTreeSet::new());
    };
    Ok(serde_json::from_str(&raw)?)
}

pub(crate) fn queue_invite_secret_upload(
    tx: &impl WasmSqlBackend,
    id: &str,
    ts: i64,
) -> Result<(), MLSError> {
    let mut pending = pending_invite_secret_uploads(tx)?;
    if pending.insert(id.to_owned()) {
        tx.put_account_meta(
            PENDING_INVITE_SECRET_UPLOADS,
            &serde_json::to_string(&pending)?,
            ts,
        )?;
    }
    Ok(())
}

fn remove_invite_secret_upload(
    tx: &impl WasmSqlBackend,
    id: &str,
    ts: i64,
) -> Result<(), MLSError> {
    let mut pending = pending_invite_secret_uploads(tx)?;
    if pending.remove(id) {
        if pending.is_empty() {
            tx.delete_account_meta(PENDING_INVITE_SECRET_UPLOADS)?;
        } else {
            tx.put_account_meta(
                PENDING_INVITE_SECRET_UPLOADS,
                &serde_json::to_string(&pending)?,
                ts,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn forget_local_invite_secret(
    tx: &impl WasmSqlBackend,
    id: &str,
    ts: i64,
) -> Result<(), MLSError> {
    tx.delete_account_meta(&invite_link::local_invite_link_secret_key(id))?;
    remove_invite_secret_upload(tx, id, ts)
}

pub(crate) fn clear_staged_invite_create(
    tx: &impl WasmSqlBackend,
    cid: &str,
    id: &str,
) -> Result<bool, MLSError> {
    let key = invite_link::pending_invite_link_create_key(cid);
    if tx
        .get_account_meta(&key)?
        .and_then(|raw| serde_json::from_str::<invite_link::PendingInviteLinkCreate>(&raw).ok())
        .is_some_and(|pending| pending.invite_link_id == id)
    {
        tx.delete_account_meta(&key)?;
        return Ok(true);
    }
    Ok(false)
}

fn discard_expired_invite_create(
    tx: &impl WasmSqlBackend,
    cid: &str,
    id: &str,
    ts: i64,
) -> Result<(), MLSError> {
    // A verified Welcome can already have installed the link without its create echo.
    if clear_staged_invite_create(tx, cid, id)?
        && !stored_invite_links(tx, cid)?.active.contains_key(id)
    {
        forget_local_invite_secret(tx, id, ts)?;
    }
    Ok(())
}

fn invite_response_conversation(
    tx: &impl WasmSqlBackend,
    cid: &str,
    prior: &Value,
    next: &Value,
    seq: i64,
    actor_did: &str,
) -> Result<Option<ConversationRow>, MLSError> {
    let Some(conversation) = tx.get_conversation(cid)? else {
        return Ok(None);
    };
    // The response, or an entry beyond it, already reached the verified cursor.
    if conversation.last_seq >= seq {
        return Ok(None);
    }
    let Some(local) = stored_local_coordinates(tx, cid)? else {
        return Ok(None);
    };
    // An earlier response can record its coordinate before the cursor closes a gap.
    if !chat_wire::steps_from_local(prior, next, Some(&local), true, cid)? {
        return Ok(None);
    }
    let roster = stored_roster(tx, cid)?;
    chat_wire::require_active_admin(roster.as_ref(), actor_did, cid)?;
    Ok(Some(conversation))
}

fn store_invite_response_cursor(
    tx: &impl WasmSqlBackend,
    mut conversation: ConversationRow,
    seq: i64,
    ts: i64,
) -> Result<Option<ConversationRow>, MLSError> {
    let gap = if seq == conversation.last_seq.saturating_add(1) {
        conversation.last_seq = seq;
        None
    } else {
        Some(conversation.clone())
    };
    conversation.updated_at_ms = ts;
    tx.upsert_conversation(&conversation)?;
    Ok(gap)
}

fn parse_url_or_fragment(raw: &str) -> Result<InviteLinkUrlPayload, MLSError> {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        invite_link::decode_invite_link_url(trimmed)
    } else {
        invite_link::decode_invite_link_fragment(trimmed)
    }
}

fn parse_invite_link_view(
    view: &Value,
    sequencer_did: &str,
    invite_url: Option<String>,
) -> Result<InviteLinkInfo, MLSError> {
    let invite_link_id = view["inviteLinkId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing inviteLinkId".into()))?
        .to_owned();
    let conversation_id = view["conversationId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing conversationId".into()))?
        .to_owned();
    let generation = view["generation"]
        .as_i64()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing generation".into()))?;
    let created_seq = view["createdSeq"]
        .as_i64()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing createdSeq".into()))?;
    let created_by_did = view["createdByDid"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing createdByDid".into()))?
        .to_owned();
    let created_by_device_id = view["createdByDeviceId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing createdByDeviceId".into()))?
        .to_owned();
    let invite_key_id = view["inviteKeyId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing inviteKeyId".into()))?
        .to_owned();
    let mode = view["mode"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing mode".into()))
        .and_then(InviteLinkMode::from_wire_str)?
        .into();
    let allowed_dids = view
        .get("allowedDids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());
    let max_uses = view
        .get("maxUses")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let use_count = view["useCount"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing useCount".into()))?;
    let expires_at = view
        .get("expiresAt")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let status = view["status"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing status".into()))?
        .to_owned();
    let created_at = view["createdAt"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("inviteLinkView missing createdAt".into()))?
        .to_owned();
    let revoked_at = view
        .get("revokedAt")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let revoked_by_did = view
        .get("revokedByDid")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let replaced_by_invite_link_id = view
        .get("replacedByInviteLinkId")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(InviteLinkInfo {
        invite_link_id,
        conversation_id,
        sequencer_did: sequencer_did.to_owned(),
        generation,
        created_seq,
        created_by_did,
        created_by_device_id,
        invite_key_id,
        mode,
        allowed_dids,
        max_uses,
        use_count,
        expires_at,
        status,
        created_at,
        revoked_at,
        revoked_by_did,
        replaced_by_invite_link_id,
        invite_url,
    })
}

fn parse_join_request_view(
    view: &Value,
    verified_redemption: bool,
) -> Result<JoinRequestInfo, MLSError> {
    let join_request_id = view["joinRequestId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing joinRequestId".into()))?
        .to_owned();
    let conversation_id = view["conversationId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing conversationId".into()))?
        .to_owned();
    let invite_link_id = view["inviteLinkId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing inviteLinkId".into()))?
        .to_owned();
    let requester_did = view["requesterDid"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing requesterDid".into()))?
        .to_owned();
    let requester_device_id = view["requesterDeviceId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing requesterDeviceId".into()))?
        .to_owned();
    let recovery_request_id = view["recoveryRequestId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing recoveryRequestId".into()))?
        .to_owned();
    let status = view["status"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing status".into()))?
        .to_owned();
    let requested_at = view["requestedAt"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing requestedAt".into()))?
        .to_owned();
    let expires_at = view["expiresAt"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("joinRequestView missing expiresAt".into()))?
        .to_owned();
    let resolved_at = view
        .get("resolvedAt")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let resolved_by_did = view
        .get("resolvedByDid")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(JoinRequestInfo {
        join_request_id,
        conversation_id,
        invite_link_id,
        requester_did,
        requester_device_id,
        recovery_request_id,
        status,
        requested_at,
        expires_at,
        resolved_at,
        resolved_by_did,
        verified_redemption,
    })
}

fn parse_own_join_request_view(view: &Value) -> Result<OwnJoinRequestInfo, MLSError> {
    let join_request_id = view["joinRequestId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing joinRequestId".into()))?
        .to_owned();
    let conversation_id = view["conversationId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing conversationId".into()))?
        .to_owned();
    let sequencer_did = view["sequencerDid"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing sequencerDid".into()))?
        .to_owned();
    let invite_link_id = view["inviteLinkId"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing inviteLinkId".into()))?
        .to_owned();
    let status = view["status"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing status".into()))?
        .to_owned();
    let requested_at = view["requestedAt"]
        .as_str()
        .ok_or_else(|| MLSError::Cryptography("ownJoinRequestView missing requestedAt".into()))?
        .to_owned();
    let resolved_at = view
        .get("resolvedAt")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(OwnJoinRequestInfo {
        join_request_id,
        conversation_id,
        sequencer_did,
        invite_link_id,
        status,
        requested_at,
        resolved_at,
    })
}

fn inactive_reason_to_error(reason: Option<&str>) -> MLSError {
    match reason {
        Some("revoked") => MLSError::InvalidState("InviteLinkRevoked".into()),
        Some("expired") => MLSError::InvalidState("InviteLinkExpired".into()),
        Some("exhausted") => MLSError::InvalidState("InviteLinkExhausted".into()),
        _ => MLSError::InvalidState("InviteLinkNotFound".into()),
    }
}

/// Parse and strictly validate a `#fragment` invite link URL or raw canonical fragment (`Spec §5.1`).
///
/// Accepts `https://catbird.blue/join#...`, `https://catmos.catbird.blue/join#...`,
/// `blue.catbird://join#...`, or a bare canonical base64url fragment without exposing `inviteSecret`.
#[wasm_bindgen(js_name = parseInviteLinkUrl)]
pub fn parse_invite_link_url_js(raw_url_or_fragment: String) -> Result<JsValue, JsValue> {
    let parsed = parse_invite_link_url(&raw_url_or_fragment).map_err(mls_to_js_err)?;
    to_js_val(&parsed)
}

impl WasmMlsClient {
    pub(crate) async fn retry_pending_invite_secret_uploads(&self) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        for id in pending_invite_secret_uploads(db.backend())? {
            if let Err(error) = self.upload_pending_invite_secret(&id).await {
                tracing::warn!(%error, "OwnerMailbox invite secret upload remains pending");
            }
        }
        Ok(())
    }

    async fn upload_pending_invite_secret(&self, id: &str) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        if !pending_invite_secret_uploads(db.backend())?.contains(id) {
            return Ok(());
        }
        let key = invite_link::local_invite_link_secret_key(id);
        if let Some(raw) = db.backend().get_account_meta(&key)? {
            let record: AdminInviteLinkSecretRecord = serde_json::from_str(&raw)?;
            let links = stored_invite_links(db.backend(), &record.conversation_id)?;
            if links.active.contains_key(id) {
                self.put_owner_mailbox_invite_link_secret_impl(&record)
                    .await?;
                if db.backend().get_account_meta(&key)?.is_none() {
                    self.delete_owner_mailbox_invite_link_secret_impl(id)
                        .await?;
                }
            }
        }
        db.write_tx(|tx| remove_invite_secret_upload(tx, id, now_ms()))
    }

    fn require_active_enrolled_session(
        &self,
    ) -> Result<
        (
            zeroize::Zeroizing<String>,
            String,
            openmls_basic_credential::SignatureKeyPair,
            i64,
        ),
        MLSError,
    > {
        if self.is_device_pending_approval_impl()? {
            return Err(MLSError::InvalidState("DevicePendingApproval".into()));
        }
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        Ok((session_token, canonical_dev_id, signer, auth_gen))
    }

    pub(crate) fn require_active_group_for_invite_admin(
        &self,
        cid: &str,
    ) -> Result<(String, Value, Option<String>, Option<String>), MLSError> {
        CanonicalUuid::parse(cid)
            .map_err(|e| MLSError::invalid_input(format!("invalid conversationId: {e}")))?;
        let backend = self.require_db_mls()?.backend();
        let convo = backend
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::InvalidState("ConversationNotFound".into()))?;
        let kind = backend.get_account_meta(&format!("conversation_kind:{cid}"))?;
        if kind.as_deref() == Some("direct") {
            return Err(MLSError::InvalidState(
                "DirectParticipantMutationForbidden".into(),
            ));
        }
        let roster = stored_roster(backend, cid)?;
        let _ = chat_wire::require_active_admin_or_channel_moderator(
            roster.as_ref(),
            kind.as_deref(),
            &self.account_did,
            cid,
        )?;
        let prior = self
            .local_coordinates(cid)?
            .ok_or_else(|| MLSError::InvalidState("ConversationNotFound".into()))?;
        if prior["lifecycle"].as_str() != Some("active") {
            return Err(MLSError::InvalidState("conversation is not active".into()));
        }
        let sequencer_did = if convo.sequencer_did.is_empty() {
            self.home_ds_did.clone()
        } else {
            convo.sequencer_did
        };
        let group_meta = backend.get_group_metadata(cid)?;
        let default_title = group_meta
            .as_ref()
            .and_then(|m| m.title.clone())
            .or(convo.title)
            .filter(|s| !s.trim().is_empty());
        let default_desc = group_meta
            .and_then(|m| m.description)
            .filter(|s| !s.trim().is_empty());
        Ok((sequencer_did, prior, default_title, default_desc))
    }

    pub(crate) async fn create_invite_link_impl(
        &self,
        input: CreateInviteLinkInput,
    ) -> Result<InviteLinkInfo, MLSError> {
        let (info, _) = self.create_invite_link_internal(input, false).await?;
        Ok(info)
    }

    pub(crate) async fn create_channel_invite_link_raw_impl(
        &self,
        conversation_id: &str,
        mode: InviteLinkModeDto,
        replace_invite_link_id: Option<String>,
        preview_title: Option<String>,
        preview_description: Option<String>,
    ) -> Result<(InviteLinkInfo, String), MLSError> {
        self.create_invite_link_internal(
            CreateInviteLinkInput {
                conversation_id: conversation_id.to_owned(),
                mode,
                allowed_dids: None,
                max_uses: None,
                expires_at: None,
                replace_invite_link_id,
                preview_title,
                preview_description,
                inviter_handle: None,
            },
            false,
        )
        .await
    }

    pub(crate) async fn create_invite_link_internal(
        &self,
        input: CreateInviteLinkInput,
        publish_channel_replacement: bool,
    ) -> Result<(InviteLinkInfo, String), MLSError> {
        let (session_token, canonical_dev_id, signer, auth_gen) =
            self.require_active_enrolled_session()?;
        let cid = input.conversation_id.trim();
        let (sequencer_did, prior, default_title, default_desc) =
            self.require_active_group_for_invite_admin(cid)?;

        let prior_sv = prior["stateVersion"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("prior coordinate missing stateVersion".into())
        })?;
        let mut next = prior.clone();
        next["stateVersion"] = json!(prior_sv + 1);

        let allowed_dids = match input.allowed_dids {
            None => None,
            Some(dids) if dids.is_empty() => None,
            Some(dids) => {
                let mut canonical: Vec<String> = dids
                    .iter()
                    .map(|d| {
                        BareDid::parse(d.trim())
                            .map(|b| b.to_string())
                            .map_err(|e| {
                                MLSError::invalid_input(format!("invalid allowedDid: {e}"))
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                canonical.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
                canonical.dedup();
                if canonical.len() > invite_link::MAX_INVITE_ALLOWED_DIDS {
                    return Err(MLSError::invalid_input(
                        "allowedDids exceeds maximum of 99 entries",
                    ));
                }
                Some(canonical)
            }
        };

        let is_channel = self
            .require_db_mls()?
            .backend()
            .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
            .is_some_and(|kind| kind == "channel");
        let max_uses_cap = if is_channel {
            invite_link::MAX_CHANNEL_INVITE_LINK_USES as u32
        } else {
            invite_link::MAX_INVITE_LINK_USES as u32
        };
        if let Some(max_uses) = input.max_uses {
            if !(1..=max_uses_cap).contains(&max_uses) {
                return Err(MLSError::invalid_input(format!(
                    "maxUses must be in 1..={max_uses_cap}"
                )));
            }
        }
        if let Some(ref exp) = input.expires_at {
            CanonicalTimestamp::parse(exp)
                .map_err(|e| MLSError::invalid_input(format!("invalid expiresAt: {e}")))?;
        }
        let replace_id = match input.replace_invite_link_id.as_deref() {
            Some(id) if !id.trim().is_empty() => {
                let parsed = CanonicalUuid::parse(id.trim()).map_err(|e| {
                    MLSError::invalid_input(format!("invalid replaceInviteLinkId: {e}"))
                })?;
                Some(parsed.to_string())
            }
            _ => None,
        };

        let title = input
            .preview_title
            .filter(|s| !s.trim().is_empty())
            .or(default_title)
            .unwrap_or_else(|| "Group Chat".to_owned());
        let description = input
            .preview_description
            .filter(|s| !s.trim().is_empty())
            .or(default_desc);
        let inviter_handle = input.inviter_handle.filter(|s| !s.trim().is_empty());

        let mode: InviteLinkMode = input.mode.into();
        let mode_str = mode.as_wire_str();
        let signer_key_id = derive_key_id(signer.public());
        let pending_key = invite_link::pending_invite_link_create_key(cid);
        let db = self.require_db_mls()?;

        let existing_pending = db
            .backend()
            .get_account_meta(&pending_key)?
            .and_then(|raw| serde_json::from_str::<invite_link::PendingInviteLinkCreate>(&raw).ok())
            .filter(|p| {
                p.matches_request(
                    &prior,
                    &self.account_did,
                    &canonical_dev_id,
                    auth_gen,
                    &signer_key_id,
                    mode_str,
                    &allowed_dids,
                    input.max_uses,
                    &input.expires_at,
                    &replace_id,
                    &title,
                    &description,
                    &inviter_handle,
                )
            });

        let (invite_link_id, secret_record, submitted) = if let Some(pending) = existing_pending {
            (
                pending.invite_link_id,
                pending.secret_record,
                pending.submitted,
            )
        } else {
            let invite_secret: [u8; 32] = random_array()?;
            let preview_nonce: [u8; 12] = random_array()?;
            let invite_link_id = uuid::Uuid::new_v4().to_string();
            let transition_id = uuid::Uuid::new_v4().to_string();
            let signed_at = chat_wire::now_rfc3339_millis();

            let keys = invite_link::derive_invite_link_keys(&invite_secret);
            let preview_plaintext = InviteLinkPreviewPlaintext {
                conversation_id: cid.to_owned(),
                title: title.clone(),
                description: description.clone(),
                inviter_handle: inviter_handle.clone(),
            };
            let encrypted_preview = invite_link::encrypt_invite_preview(
                &keys.preview_key,
                &preview_nonce,
                &invite_link_id,
                &sequencer_did,
                &preview_plaintext,
            )?;

            let mut body = json!({
                "$type": "blue.catbird.chat.defs#inviteLinkCreateBody",
                "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-CREATE\0",
                "conversationId": cid,
                "transitionId": transition_id,
                "actorDid": self.account_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": signer_key_id,
                "authGeneration": auth_gen,
                "prior": prior,
                "next": next,
                "inviteLinkId": invite_link_id,
                "invitePublicKey": STANDARD.encode(keys.public_key),
                "inviteKeyId": keys.key_id,
                "mode": mode_str,
                "previewSha256": STANDARD.encode(encrypted_preview.sha256),
                "previewNonce": STANDARD.encode(encrypted_preview.nonce),
                "idempotencyKey": transition_id,
                "signedAt": signed_at,
            });
            if let Some(ref dids) = allowed_dids {
                body["allowedDids"] = json!(dids);
            }
            if let Some(max_uses) = input.max_uses {
                body["maxUses"] = json!(max_uses);
            }
            if let Some(ref exp) = input.expires_at {
                body["expiresAt"] = json!(exp);
            }
            if let Some(ref replace) = replace_id {
                body["replaceInviteLinkId"] = json!(replace);
            }

            let signed_request = chat_wire::sign_clean_chat_wrapper(
                &self.account_did,
                &canonical_dev_id,
                Some(auth_gen),
                CanonicalOperation::CreateInviteLink,
                &body,
                &signer,
            )?;
            let submitted = json!({
                "signedRequest": signed_request,
                "encryptedPreview": { "$bytes": STANDARD.encode(&encrypted_preview.ciphertext) },
            });
            let secret_record = AdminInviteLinkSecretRecord::new(
                invite_link_id.clone(),
                cid.to_owned(),
                sequencer_did.clone(),
                &invite_secret,
                signed_at,
            )?;
            let pending = invite_link::PendingInviteLinkCreate {
                prior: prior.clone(),
                next: next.clone(),
                actor_did: self.account_did.clone(),
                actor_device_id: canonical_dev_id.clone(),
                auth_generation: auth_gen,
                key_id: signer_key_id,
                mode: mode_str.to_owned(),
                allowed_dids: allowed_dids.clone(),
                max_uses: input.max_uses,
                expires_at: input.expires_at.clone(),
                replace_id: replace_id.clone(),
                title,
                description,
                inviter_handle,
                invite_link_id: invite_link_id.clone(),
                secret_record: secret_record.clone(),
                submitted: submitted.clone(),
            };
            let stage_ts = now_ms();
            let secret_json = serde_json::to_string(&secret_record)?;
            let pending_json = serde_json::to_string(&pending)?;
            db.write_tx(|tx| {
                tx.put_account_meta(
                    &invite_link::local_invite_link_secret_key(&invite_link_id),
                    &secret_json,
                    stage_ts,
                )?;
                tx.put_account_meta(&pending_key, &pending_json, stage_ts)
            })?;
            (invite_link_id, secret_record, submitted)
        };

        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &submitted["signedRequest"],
            SignedMutationKind::InviteLinkCreate,
            signer.public(),
        )?;
        let wire_body = serde_json::to_vec(&submitted)
            .map_err(|e| MLSError::Internal(format!("serialize createInviteLink body: {e}")))?;

        if publish_channel_replacement {
            // Persist the pair before sending. A sync may accept the verified echo
            // even when this call never receives the delivery service response.
            let previous = replace_id.as_deref().ok_or_else(|| {
                MLSError::InvalidState("channel publication requires a replaced link".into())
            })?;
            self.stage_channel_invite_publication(cid, previous, &invite_link_id)?;
        }

        let resp_bytes = match self
            .ds_post_json(
                &session_token,
                "blue.catbird.chat.createInviteLink",
                wire_body,
            )
            .await
        {
            Ok(bytes) => bytes,
            Err(error) => {
                if http_refusal(&error).is_some_and(|(status, code)| {
                    chat_wire::group_creation_refusal_is_expired(status, code.as_deref())
                }) {
                    // The sequencer checks committed replay before terminal expiry. Retire
                    // only this uncommitted stage so the next attempt can sign again.
                    db.write_tx(|tx| {
                        discard_expired_invite_create(tx, cid, &invite_link_id, now_ms())
                    })?;
                }
                return Err(error);
            }
        };
        let answer: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| MLSError::Internal(format!("parse createInviteLink response: {e}")))?;

        let seq = verify_own_entry_answer(&answer, &submitted)?;
        self.verify_control_entry_receipt(
            &session_token,
            &sequencer_did,
            cid,
            &answer["entry"],
            &verified_body,
            &request_digest,
        )
        .await?;

        let secret_bytes = secret_record.invite_secret_bytes()?;
        let invite_url =
            invite_link::encode_invite_link_url(&invite_link_id, &secret_bytes, &sequencer_did)?;
        let next_str = serde_json::to_string(&next)?;
        let verified_link =
            VerifiedActiveInviteLink::from_create_body(&verified_body, seq.max(0) as u64)?;
        let created_ts = invite_link::invite_entry_received_at(&answer["entry"])?;
        let ts = now_ms();
        let secret_json = serde_json::to_string(&secret_record)?;
        let gap_convo = self.require_db_mls()?.write_tx(|tx| {
            let Some(conversation) =
                invite_response_conversation(tx, cid, &prior, &next, seq, &self.account_did)?
            else {
                return Ok(None);
            };
            let mut table = stored_invite_links(tx, cid)?;
            table.apply_link_created_at(verified_link, replace_id.as_deref(), Some(created_ts))?;
            store_invite_links(tx, cid, &table, ts)?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, ts)?;
            tx.put_account_meta(
                &invite_link::local_invite_link_secret_key(&invite_link_id),
                &secret_json,
                ts,
            )?;
            clear_staged_invite_create(tx, cid, &invite_link_id)?;
            queue_invite_secret_upload(tx, &invite_link_id, ts)?;
            if let Some(ref old_id) = replace_id {
                forget_local_invite_secret(tx, old_id, ts)?;
            }
            store_invite_response_cursor(tx, conversation, seq, ts)
        })?;
        if let Some(convo) = gap_convo {
            let _ = self
                .sync_conversation_entries(&session_token, &canonical_dev_id, &signer, &convo)
                .await;
        }

        if let Err(err) = self.upload_pending_invite_secret(&invite_link_id).await {
            tracing::warn!(
                %err,
                invite_link_id = %invite_link_id,
                "OwnerMailbox inviteLinkSecret write skipped/deferred; local secret retained"
            );
        }
        if let Some(ref old_id) = replace_id {
            if let Err(err) = self
                .delete_owner_mailbox_invite_link_secret_impl(old_id)
                .await
            {
                tracing::warn!(
                    %err,
                    replaced_invite_link_id = %old_id,
                    "OwnerMailbox inviteLinkSecret delete for replaced link skipped"
                );
            }
        }

        let raw_secret_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_bytes);
        let info = parse_invite_link_view(&answer["inviteLink"], &sequencer_did, Some(invite_url))?;
        Ok((info, raw_secret_b64))
    }

    pub(crate) async fn revoke_invite_link_impl(
        &self,
        conversation_id: &str,
        invite_link_id: &str,
    ) -> Result<(), MLSError> {
        let (session_token, canonical_dev_id, signer, auth_gen) =
            self.require_active_enrolled_session()?;
        let cid = conversation_id.trim();
        let link_id = CanonicalUuid::parse(invite_link_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid inviteLinkId: {e}")))?
            .to_string();
        let (sequencer_did, prior, _, _) = self.require_active_group_for_invite_admin(cid)?;
        let prior_sv = prior["stateVersion"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("prior coordinate missing stateVersion".into())
        })?;
        let mut next = prior.clone();
        next["stateVersion"] = json!(prior_sv + 1);

        let transition_id = uuid::Uuid::new_v4().to_string();
        let body = json!({
            "$type": "blue.catbird.chat.defs#inviteLinkRevokeBody",
            "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REVOKE\0",
            "conversationId": cid,
            "inviteLinkId": link_id,
            "transitionId": transition_id,
            "actorDid": self.account_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_gen,
            "prior": prior,
            "next": next,
            "idempotencyKey": transition_id,
            "signedAt": chat_wire::now_rfc3339_millis(),
        });

        let answer = self
            .submit_signed_chat_op_for_authority(
                &session_token,
                SignedChatSubmission {
                    device_id: &canonical_dev_id,
                    auth_generation: Some(auth_gen),
                    operation: CanonicalOperation::RevokeInviteLink,
                    body_value: &body,
                    signer: &signer,
                },
                Some(&sequencer_did),
            )
            .await?;
        let seq = answer["entry"]["seq"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("revokeInviteLink answer missing entry.seq".into())
        })?;
        let next_str = serde_json::to_string(&next)?;
        let ts = now_ms();
        let gap_convo = self.require_db_mls()?.write_tx(|tx| {
            let Some(conversation) =
                invite_response_conversation(tx, cid, &prior, &next, seq, &self.account_did)?
            else {
                return Ok(None);
            };
            let mut table = stored_invite_links(tx, cid)?;
            table.apply_link_revoked(&link_id);
            store_invite_links(tx, cid, &table, ts)?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, ts)?;
            forget_local_invite_secret(tx, &link_id, ts)?;
            store_invite_response_cursor(tx, conversation, seq, ts)
        })?;
        if let Some(convo) = gap_convo {
            let _ = self
                .sync_conversation_entries(&session_token, &canonical_dev_id, &signer, &convo)
                .await;
        }

        if let Err(err) = self
            .delete_owner_mailbox_invite_link_secret_impl(&link_id)
            .await
        {
            tracing::warn!(%err, invite_link_id = %link_id, "OwnerMailbox inviteLinkSecret delete skipped");
        }
        Ok(())
    }

    async fn fetch_invite_link_preview_json(
        &self,
        url: &str,
        timeout_ms: u64,
    ) -> Result<Value, MLSError> {
        let out = crate::wasm_client_sync::send_bounded_http(
            self.http.get(url).header("Accept", "application/json"),
            MAX_INVITE_PREVIEW_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            timeout_ms,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("GET getInviteLinkPreview failed: {e}")))?;
        if !(200..300).contains(&out.status) {
            return Err(MLSError::Internal(format!(
                "GET blue.catbird.chat.getInviteLinkPreview returned HTTP {}: {}",
                out.status,
                String::from_utf8_lossy(&out.body)
            )));
        }
        serde_json::from_slice(&out.body)
            .map_err(|e| MLSError::Internal(format!("parse getInviteLinkPreview response: {e}")))
    }

    pub(crate) async fn preview_invite_link_impl(
        &self,
        raw_url_or_fragment: &str,
    ) -> Result<InviteLinkPreviewInfo, MLSError> {
        let parsed = parse_url_or_fragment(raw_url_or_fragment)?;
        let keys = invite_link::derive_invite_link_keys(&parsed.invite_secret);

        let base = self.ds_base();
        let url = preview_invite_link_url(&base, &parsed.invite_link_id, &parsed.sequencer_did)?;
        let val = self
            .fetch_invite_link_preview_json(&url, crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS)
            .await?;
        let active = val["active"].as_bool().ok_or_else(|| {
            MLSError::Cryptography("getInviteLinkPreview missing active boolean".into())
        })?;
        if !active {
            let inactive_reason = val
                .get("inactiveReason")
                .and_then(Value::as_str)
                .map(str::to_owned);
            return Ok(InviteLinkPreviewInfo {
                invite_link_id: parsed.invite_link_id,
                sequencer_did: parsed.sequencer_did,
                active: false,
                inactive_reason,
                mode: None,
                conversation_id: None,
                title: None,
                description: None,
                inviter_handle: None,
                member_count: None,
                expires_at: None,
                restricted_by_allowlist: false,
            });
        }

        let ct = chat_wire::json_bytes(val.get("encryptedPreview").ok_or_else(|| {
            MLSError::Cryptography("active preview missing encryptedPreview".into())
        })?)?;
        let nonce = chat_wire::json_bytes(val.get("previewNonce").ok_or_else(|| {
            MLSError::Cryptography("active preview missing previewNonce".into())
        })?)?;
        let decrypted = invite_link::decrypt_invite_preview(
            &keys.preview_key,
            &nonce,
            &parsed.invite_link_id,
            &parsed.sequencer_did,
            &ct,
        )?;
        let mode = val
            .get("mode")
            .and_then(Value::as_str)
            .map(InviteLinkMode::from_wire_str)
            .transpose()?
            .map(InviteLinkModeDto::from);
        let member_count = val
            .get("memberCount")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let expires_at = val
            .get("expiresAt")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let restricted_by_allowlist = val
            .get("restrictedByAllowlist")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        Ok(InviteLinkPreviewInfo {
            invite_link_id: parsed.invite_link_id,
            sequencer_did: parsed.sequencer_did,
            active: true,
            inactive_reason: None,
            mode,
            conversation_id: Some(decrypted.conversation_id),
            title: Some(decrypted.title),
            description: decrypted.description,
            inviter_handle: decrypted.inviter_handle,
            member_count,
            expires_at,
            restricted_by_allowlist,
        })
    }

    pub(crate) async fn list_invite_links_impl(
        &self,
        conversation_id: &str,
        include_revoked: bool,
    ) -> Result<Vec<InviteLinkInfo>, MLSError> {
        let (session_token, canonical_dev_id, signer, _) =
            self.require_active_enrolled_session()?;
        let cid = conversation_id.trim();
        CanonicalUuid::parse(cid)
            .map_err(|e| MLSError::invalid_input(format!("invalid conversationId: {e}")))?;

        let db = self.require_db_mls()?;
        let roster = stored_roster(db.backend(), cid)?;
        chat_wire::require_active_admin(roster.as_ref(), &self.account_did, cid)?;
        let sequencer_did = db
            .backend()
            .get_conversation(cid)?
            .map(|c| c.sequencer_did)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.home_ds_did.clone());

        let mut params = vec![
            ("actorDeviceId", canonical_dev_id.as_str()),
            ("conversationId", cid),
        ];
        if include_revoked {
            params.push(("includeRevoked", "true"));
        }
        let resp = self
            .ds_signed_get(
                &session_token,
                &canonical_dev_id,
                "blue.catbird.chat.listInviteLinks",
                &params,
                &signer,
            )
            .await?;
        let links = resp["links"]
            .as_array()
            .ok_or_else(|| MLSError::Cryptography("listInviteLinks missing links array".into()))?;

        let table = stored_invite_links(db.backend(), cid)?;
        let mut secret_by_id: BTreeMap<String, AdminInviteLinkSecretRecord> = BTreeMap::new();
        let mut missing_active_secret = false;
        for view in links {
            let Some(verified) = verified_active_link_for_view(view, cid, &table) else {
                continue;
            };
            let id = verified.invite_link_id.as_str();
            if let Some(raw) = db
                .backend()
                .get_account_meta(&invite_link::local_invite_link_secret_key(id))?
            {
                if let Ok(rec) = serde_json::from_str::<AdminInviteLinkSecretRecord>(&raw) {
                    if secret_matches_verified_link(&rec, cid, verified) {
                        secret_by_id.insert(id.to_owned(), rec);
                        continue;
                    }
                }
            }
            if view["createdByDid"].as_str() == Some(self.account_did.as_str()) {
                missing_active_secret = true;
            }
        }

        if missing_active_secret {
            if let Ok(mailbox_records) = self.list_owner_mailbox_invite_link_secrets_impl().await {
                let ts = now_ms();
                let mut to_cache = Vec::new();
                for rec in mailbox_records {
                    let Some(verified) = table.active.get(&rec.invite_link_id) else {
                        continue;
                    };
                    if !secret_matches_verified_link(&rec, cid, verified) {
                        continue;
                    }
                    if !secret_by_id.contains_key(&rec.invite_link_id) {
                        to_cache.push(rec.clone());
                    }
                    secret_by_id.insert(rec.invite_link_id.clone(), rec);
                }
                if !to_cache.is_empty() {
                    let _ = db.write_tx(|tx| {
                        let current_table = stored_invite_links(tx, cid)?;
                        for rec in &to_cache {
                            let Some(verified) = current_table.active.get(&rec.invite_link_id)
                            else {
                                continue;
                            };
                            if !secret_matches_verified_link(rec, cid, verified) {
                                continue;
                            }
                            tx.put_account_meta(
                                &invite_link::local_invite_link_secret_key(&rec.invite_link_id),
                                &serde_json::to_string(rec)?,
                                ts,
                            )?;
                        }
                        Ok(())
                    });
                }
            }
        }

        let table = stored_invite_links(db.backend(), cid)?;
        let mut out = Vec::with_capacity(links.len());
        for view in links {
            let mut info = parse_invite_link_view(view, &sequencer_did, None)?;
            if info.conversation_id != cid {
                continue;
            }
            if info.status == "active" {
                if let Some(verified) = verified_active_link_for_view(view, cid, &table) {
                    info.invite_url = secret_by_id
                        .get(&info.invite_link_id)
                        .filter(|rec| secret_matches_verified_link(rec, cid, verified))
                        .and_then(|rec| rec.invite_url().ok());
                    out.push(info);
                } else if include_revoked {
                    info.status = "revoked".to_owned();
                    info.invite_url = None;
                    out.push(info);
                }
            } else {
                info.invite_url = None;
                out.push(info);
            }
        }
        Ok(out)
    }

    pub(crate) async fn redeem_channel_invite_secret_with_space_impl(
        &self,
        invite_link_id: &str,
        invite_secret_b64: &str,
        sequencer_did: &str,
        channel_space: Option<(&str, &str)>,
    ) -> Result<RedeemInviteLinkResult, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let raw_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(invite_secret_b64.trim())
            .or_else(|_| STANDARD.decode(invite_secret_b64.trim()))
            .map_err(|e| MLSError::invalid_input(format!("invalid channel inviteSecret: {e}")))?;
        let secret: [u8; invite_link::INVITE_SECRET_LEN] = raw_bytes
            .try_into()
            .map_err(|_| MLSError::invalid_input("channel inviteSecret must decode to 32 bytes"))?;
        let bare_seq = chat_wire::bare_sequencer_did(sequencer_did);
        let url = invite_link::encode_invite_link_url(invite_link_id.trim(), &secret, bare_seq)?;
        self.redeem_invite_link_with_channel_space_impl(&url, channel_space)
            .await
    }

    pub(crate) async fn redeem_invite_link_impl(
        &self,
        raw_url_or_fragment: &str,
    ) -> Result<RedeemInviteLinkResult, MLSError> {
        self.redeem_invite_link_with_channel_space_impl(raw_url_or_fragment, None)
            .await
    }

    pub(crate) async fn redeem_invite_link_with_channel_space_impl(
        &self,
        raw_url_or_fragment: &str,
        channel_space: Option<(&str, &str)>,
    ) -> Result<RedeemInviteLinkResult, MLSError> {
        let (session_token, canonical_dev_id, signer, auth_gen) =
            self.require_active_enrolled_session()?;
        let parsed = parse_url_or_fragment(raw_url_or_fragment)?;
        let preview = self.preview_invite_link_impl(raw_url_or_fragment).await?;
        if !preview.active {
            return Err(inactive_reason_to_error(preview.inactive_reason.as_deref()));
        }
        let cid = preview.conversation_id.ok_or_else(|| {
            MLSError::Cryptography("active invite link preview missing conversationId".into())
        })?;
        let keys = invite_link::derive_invite_link_keys(&parsed.invite_secret);

        let db = self.require_db_mls()?;
        let now_s = now_secs();
        let (kp_ref, kp_artifact) = db.write_tx(|tx| {
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let scoped_id = format!("{}#{}", self.account_did, canonical_dev_id);
            let cred_with_key = CredentialWithKey {
                credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                signature_key: signer.public().into(),
            };
            let floor = self.own_partridge_floor()?;
            let bundle = catbird_mls::client::apply_partridge_leaf_ext_to_kp_builder(
                KeyPackage::builder(),
                floor.as_ref(),
            )?
            .key_package_lifetime(Lifetime::init(
                now_s.saturating_sub(60),
                now_s + INVITE_JOIN_KP_LIFETIME_SECS,
            ))
            .build(CIPHERSUITE, &provider, &signer, cred_with_key)
            .map_err(|e| MLSError::Cryptography(format!("build invite-join KP: {e:?}")))?;
            let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .map_err(|e| MLSError::Internal(format!("serialize invite-join KP: {e:?}")))?;
            let kp_ref_vec = bundle
                .key_package()
                .hash_ref(provider.crypto())
                .map_err(|e| MLSError::Cryptography(format!("invite-join KP hash_ref: {e:?}")))?
                .as_slice()
                .to_vec();
            let kp_ref: [u8; 32] = kp_ref_vec
                .try_into()
                .map_err(|_| MLSError::Cryptography("keyPackageRef must be 32 bytes".into()))?;
            let sha_b64 = STANDARD.encode(Sha256::digest(&kp_bytes));
            let artifact = json!({
                "framing": "mlsMessage",
                "contentType": "keyPackage",
                "bytes": { "$bytes": STANDARD.encode(&kp_bytes) },
                "sha256": { "$bytes": sha_b64 },
                "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
            });
            Ok((kp_ref, artifact))
        })?;

        let transition_id = uuid::Uuid::new_v4().to_string();
        let recovery_request_id = uuid::Uuid::new_v4().to_string();
        let signed_at = chat_wire::now_rfc3339_millis();
        let link_proof_sig = invite_link::sign_invite_link_proof(
            &keys.signing_seed,
            &InviteLinkProofInput {
                actor_device_id: &canonical_dev_id,
                actor_did: &self.account_did,
                conversation_id: &cid,
                invite_link_id: &parsed.invite_link_id,
                key_package_ref: &kp_ref,
                recovery_request_id: &recovery_request_id,
                sequencer_did: &parsed.sequencer_did,
                transition_id: &transition_id,
            },
        )?;

        let body = json!({
            "$type": "blue.catbird.chat.defs#inviteLinkRedemptionBody",
            "signatureDomain": "CATBIRD-CHAT-INVITE-LINK-REDEEM\0",
            "conversationId": cid,
            "sequencerDid": parsed.sequencer_did,
            "inviteLinkId": parsed.invite_link_id,
            "transitionId": transition_id,
            "actorDid": self.account_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_gen,
            "recoveryRequestId": recovery_request_id,
            "keyPackageRef": STANDARD.encode(kp_ref),
            "linkProofSignature": STANDARD.encode(link_proof_sig),
            "idempotencyKey": transition_id,
            "signedAt": signed_at,
        });

        let signed_request = chat_wire::sign_clean_chat_wrapper(
            &self.account_did,
            &canonical_dev_id,
            Some(auth_gen),
            CanonicalOperation::RedeemInviteLink,
            &body,
            &signer,
        )?;
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &signed_request,
            SignedMutationKind::InviteLinkRedemption,
            signer.public(),
        )?;

        let submitted = json!({
            "signedRequest": signed_request,
            "keyPackage": kp_artifact,
        });
        let wire_body = serde_json::to_vec(&submitted)
            .map_err(|e| MLSError::Internal(format!("serialize redeemInviteLink body: {e}")))?;

        // D1: ALWAYS submit to caller's home DS. When redeeming a workspace channel invite link
        // during OD-1C transition, attach a fresh single-use delegationToken proactively (and
        // reactively retry once on `ChannelAuthorizationRequired`).
        let od1c_binding_owned = channel_space.map(|(g_did, sp_uri)| {
            (
                catbird_mls::metadata::WorkspaceBinding {
                    group_did: g_did.to_owned(),
                    channel_space_uri: sp_uri.to_owned(),
                    channel_rkey: "redeem".to_owned(),
                    channel_mode: "mls".to_owned(),
                    history_policy: catbird_mls::metadata::ChannelHistoryPolicy::Shared,
                    history_rolling_days: None,
                    post_policy: catbird_mls::metadata::ChannelPostPolicy::AllMembers,
                    predecessor_conversation_id: None,
                },
                self.is_od1c_enforcement_enabled_impl().unwrap_or(false)
                    || self.is_channel_od1c_enabled_impl(&cid).unwrap_or(false),
            )
        });
        let resp_bytes = self
            .ds_post_json_with_od1c(
                &session_token,
                "blue.catbird.chat.redeemInviteLink",
                wire_body,
                od1c_binding_owned.as_ref().map(|(b, e)| (b, *e)),
                true,
            )
            .await?;
        let answer: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| MLSError::Internal(format!("parse redeemInviteLink response: {e}")))?;

        let outcome_str = answer["outcome"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("redeemInviteLink missing outcome".into()))?;
        match outcome_str {
            "joinedAwaitingLeaf" => {
                let _seq = verify_own_entry_answer(&answer, &submitted)?;
                self.verify_control_entry_receipt(
                    &session_token,
                    &parsed.sequencer_did,
                    &cid,
                    &answer["entry"],
                    &verified_body,
                    &request_digest,
                )
                .await?;
                let recovery_view = answer.get("recovery").ok_or_else(|| {
                    MLSError::Cryptography("joinedAwaitingLeaf answer missing recovery".into())
                })?;
                let record = chat_wire::own_leaf_recovery_record(
                    recovery_view,
                    &cid,
                    &self.account_did,
                    &canonical_dev_id,
                )?;
                if record["recoveryRequestId"].as_str() != Some(recovery_request_id.as_str()) {
                    return Err(MLSError::Cryptography(
                        "redeemInviteLink recovery view recoveryRequestId mismatch".into(),
                    ));
                }
                let ts = now_ms();
                db.write_tx(|tx| {
                    tx.put_account_meta(
                        &chat_wire::own_leaf_recovery_key(&cid),
                        &record.to_string(),
                        ts,
                    )
                })?;
                Ok(RedeemInviteLinkResult {
                    outcome: RedeemInviteLinkOutcomeDto::JoinedAwaitingLeaf,
                    conversation_id: cid,
                    sequencer_did: parsed.sequencer_did,
                    invite_link_id: parsed.invite_link_id,
                    recovery_request_id: Some(recovery_request_id),
                    join_request: None,
                })
            }
            "joinRequested" => {
                let jr = parse_and_verify_redeem_join_request_view(
                    &cid,
                    &answer["joinRequest"],
                    &verified_body,
                    kp_ref,
                    request_digest,
                )?;
                Ok(RedeemInviteLinkResult {
                    outcome: RedeemInviteLinkOutcomeDto::JoinRequested,
                    conversation_id: cid,
                    sequencer_did: parsed.sequencer_did,
                    invite_link_id: parsed.invite_link_id,
                    recovery_request_id: None,
                    join_request: Some(jr),
                })
            }
            "alreadyParticipant" => Ok(RedeemInviteLinkResult {
                outcome: RedeemInviteLinkOutcomeDto::AlreadyParticipant,
                conversation_id: cid,
                sequencer_did: parsed.sequencer_did,
                invite_link_id: parsed.invite_link_id,
                recovery_request_id: None,
                join_request: None,
            }),
            other => Err(MLSError::Cryptography(format!(
                "unknown redeemInviteLink outcome: {other}"
            ))),
        }
    }

    pub(crate) async fn resolve_join_request_impl(
        &self,
        conversation_id: &str,
        join_request_id: &str,
        approve: bool,
    ) -> Result<ResolveJoinRequestResult, MLSError> {
        let (session_token, canonical_dev_id, signer, auth_gen) =
            self.require_active_enrolled_session()?;
        let cid = conversation_id.trim();
        let jr_id = CanonicalUuid::parse(join_request_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid joinRequestId: {e}")))?
            .to_string();
        let (sequencer_did, prior, _, _) = self.require_active_group_for_invite_admin(cid)?;

        let transition_id = uuid::Uuid::new_v4().to_string();
        let signed_at = chat_wire::now_rfc3339_millis();

        if !approve {
            let body = json!({
                "$type": "blue.catbird.chat.defs#joinRequestRejectBody",
                "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-REJECT\0",
                "conversationId": cid,
                "joinRequestId": jr_id,
                "decision": "reject",
                "transitionId": transition_id,
                "actorDid": self.account_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_gen,
                "idempotencyKey": transition_id,
                "signedAt": signed_at,
            });
            let answer = self
                .submit_signed_chat_op(
                    &session_token,
                    &canonical_dev_id,
                    Some(auth_gen),
                    CanonicalOperation::ResolveJoinRequest,
                    &body,
                    &signer,
                )
                .await?;
            let jr = parse_join_request_view(&answer["joinRequest"], false)?;
            return Ok(ResolveJoinRequestResult {
                join_request: jr,
                approved: false,
                fulfilled_welcome: false,
            });
        }

        let list_resp = self
            .ds_signed_get(
                &session_token,
                &canonical_dev_id,
                "blue.catbird.chat.listJoinRequests",
                &[
                    ("actorDeviceId", canonical_dev_id.as_str()),
                    ("conversationId", cid),
                ],
                &signer,
            )
            .await?;
        let target_req = list_resp["requests"]
            .as_array()
            .and_then(|arr| {
                arr.iter()
                    .find(|item| item["joinRequestId"].as_str() == Some(jr_id.as_str()))
            })
            .ok_or_else(|| MLSError::InvalidState("JoinRequestNotFound".into()))?;

        let signed_redemption = target_req.get("signedRedemption").ok_or_else(|| {
            MLSError::Cryptography("O8: joinRequestView missing signedRedemption".into())
        })?;
        let req_did = signed_redemption
            .pointer("/body/actorDid")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MLSError::Cryptography("O8: signedRedemption missing actorDid".into())
            })?;
        let req_dev = signed_redemption
            .pointer("/body/actorDeviceId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MLSError::Cryptography("O8: signedRedemption missing actorDeviceId".into())
            })?;
        let mut peer_map = BTreeMap::new();
        let req_key = self
            .pds_device_key(&session_token, &mut peer_map, req_did, req_dev)
            .await?;
        let (verified_redemption, redemption_digest) =
            chat_wire::verify_signed_mutation_body_and_digest(
                signed_redemption,
                SignedMutationKind::InviteLinkRedemption,
                &req_key,
            )?;
        let view_digest =
            chat_wire::json_bytes(target_req.get("redemptionDigest").ok_or_else(|| {
                MLSError::Cryptography("joinRequestView missing redemptionDigest".into())
            })?)?;
        if view_digest.as_slice() != redemption_digest {
            return Err(MLSError::Cryptography(
                "O8: joinRequestView redemptionDigest does not match signedRedemption".into(),
            ));
        }

        let invite_link_id = verified_redemption["inviteLinkId"]
            .as_str()
            .ok_or_else(|| {
                MLSError::Cryptography("signedRedemption missing inviteLinkId".into())
            })?;
        let db = self.require_db_mls()?;
        let kp_ref = {
            let table = stored_invite_links(db.backend(), cid)?;
            let link = table.active.get(invite_link_id).ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "O8: invite link {invite_link_id} is not active in local verified state"
                ))
            })?;
            let kp_ref = invite_link::verify_redemption_proof_against_link(
                cid,
                &sequencer_did,
                &verified_redemption,
                link,
            )?;
            invite_link::verify_join_request_view_binding(
                cid,
                target_req,
                &verified_redemption,
                kp_ref,
            )?;
            let already_pending = stored_roster(db.backend(), cid)?
                .as_ref()
                .and_then(|r| r.get(req_did))
                .is_some_and(|row| row["status"] == "pending");
            let expected_mode = if already_pending {
                None
            } else {
                Some(InviteLinkMode::ApprovalRequired)
            };
            link.check_redemption_policy(req_did, &signed_at, expected_mode)?;
            kp_ref
        };

        let prior_sv = prior["stateVersion"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("prior coordinate missing stateVersion".into())
        })?;
        let mut next = prior.clone();
        next["stateVersion"] = json!(prior_sv + 1);
        let next_gen = next["generation"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("next coordinate missing generation".into()))?;

        let body = json!({
            "$type": "blue.catbird.chat.defs#joinRequestApproveBody",
            "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-APPROVE\0",
            "conversationId": cid,
            "joinRequestId": jr_id,
            "joinRequestDigest": STANDARD.encode(redemption_digest),
            "decision": "approve",
            "transitionId": transition_id,
            "actorDid": self.account_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_gen,
            "prior": prior,
            "next": next,
            "idempotencyKey": transition_id,
            "signedAt": signed_at,
        });

        let signed_request = chat_wire::sign_clean_chat_wrapper(
            &self.account_did,
            &canonical_dev_id,
            Some(auth_gen),
            CanonicalOperation::ResolveJoinRequest,
            &body,
            &signer,
        )?;
        let (verified_approve, approve_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &signed_request,
            SignedMutationKind::JoinRequestApprove,
            signer.public(),
        )?;
        let submitted = json!({ "signedRequest": signed_request });
        let wire_body = serde_json::to_vec(&submitted)
            .map_err(|e| MLSError::Internal(format!("serialize resolveJoinRequest body: {e}")))?;

        let resp_bytes = self
            .ds_post_json(
                &session_token,
                "blue.catbird.chat.resolveJoinRequest",
                wire_body,
            )
            .await?;
        let answer: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| MLSError::Internal(format!("parse resolveJoinRequest response: {e}")))?;

        let seq = verify_own_entry_answer(&answer, &submitted)?;
        self.verify_control_entry_receipt(
            &session_token,
            &sequencer_did,
            cid,
            &answer["entry"],
            &verified_approve,
            &approve_digest,
        )
        .await?;

        let received_at = invite_link::invite_entry_received_at(&answer["entry"])?;
        let auth = answer
            .get("recovery")
            .or_else(|| answer["entry"].get("recovery"))
            .filter(|v| !v.is_null())
            .map(|recovery| {
                invite_link::verified_join_add_from_entry(
                    cid,
                    &verified_redemption,
                    recovery,
                    kp_ref,
                    next_gen,
                    Some(&jr_id),
                    seq.max(0) as u64,
                )
            })
            .transpose()?;
        let approved_recovery_id = auth.as_ref().map(|auth| auth.recovery_request_id.clone());

        let next_str = serde_json::to_string(&next)?;
        let ts = now_ms();
        let gap_convo = db.write_tx(|tx| {
            let Some(conversation) =
                invite_response_conversation(tx, cid, &prior, &next, seq, &self.account_did)?
            else {
                return Ok(None);
            };
            let mut table = stored_invite_links(tx, cid)?;
            let already_pending = stored_roster(tx, cid)?
                .as_ref()
                .and_then(|r| r.get(req_did))
                .is_some_and(|row| row["status"] == "pending");
            let expected_mode = if already_pending {
                None
            } else {
                Some(InviteLinkMode::ApprovalRequired)
            };
            table.apply_verified_redemption(
                invite_link_id,
                expected_mode,
                req_did,
                received_at,
                auth,
            )?;
            store_invite_links(tx, cid, &table, ts)?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, ts)?;
            apply_verified_invite_admission(tx, cid, req_did, seq, ts)?;
            store_invite_response_cursor(tx, conversation, seq, ts)
        })?;
        if let Some(convo) = gap_convo {
            let _ = self
                .sync_conversation_entries(&session_token, &canonical_dev_id, &signer, &convo)
                .await;
        }

        // Immediately fulfill the promoted joinAdd recovery in the same operation (`Spec §5.5`).
        let fulfilled_welcome = if let Some(recovery_id) = approved_recovery_id.as_deref() {
            match self
                .fulfill_approved_invite_request(
                    &session_token,
                    &canonical_dev_id,
                    &signer,
                    auth_gen,
                    cid,
                    recovery_id,
                )
                .await
            {
                Ok(fulfilled) => fulfilled,
                Err(err) => {
                    tracing::warn!(
                        %err,
                        conversation_id = %cid,
                        join_request_id = %jr_id,
                        "immediate post-approve joinAdd fulfillment deferred to next sync"
                    );
                    false
                }
            }
        } else {
            false
        };

        let jr = parse_join_request_view(&answer["joinRequest"], true)?;
        Ok(ResolveJoinRequestResult {
            join_request: jr,
            approved: true,
            fulfilled_welcome,
        })
    }

    pub(crate) async fn withdraw_join_request_impl(
        &self,
        conversation_id: &str,
        sequencer_did: &str,
        join_request_id: &str,
    ) -> Result<OwnJoinRequestInfo, MLSError> {
        let (session_token, canonical_dev_id, signer, auth_gen) =
            self.require_active_enrolled_session()?;
        let cid = CanonicalUuid::parse(conversation_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid conversationId: {e}")))?
            .to_string();
        let seq_did = BareDid::parse(sequencer_did.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid sequencerDid: {e}")))?
            .to_string();
        let jr_id = CanonicalUuid::parse(join_request_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid joinRequestId: {e}")))?
            .to_string();
        let transition_id = uuid::Uuid::new_v4().to_string();

        let body = json!({
            "$type": "blue.catbird.chat.defs#joinRequestWithdrawBody",
            "signatureDomain": "CATBIRD-CHAT-JOIN-REQUEST-WITHDRAW\0",
            "conversationId": cid,
            "sequencerDid": seq_did,
            "joinRequestId": jr_id,
            "transitionId": transition_id,
            "actorDid": self.account_did,
            "actorDeviceId": canonical_dev_id,
            "keyId": derive_key_id(signer.public()),
            "authGeneration": auth_gen,
            "idempotencyKey": transition_id,
            "signedAt": chat_wire::now_rfc3339_millis(),
        });

        let answer = self
            .submit_signed_chat_op(
                &session_token,
                &canonical_dev_id,
                Some(auth_gen),
                CanonicalOperation::WithdrawJoinRequest,
                &body,
                &signer,
            )
            .await?;
        parse_own_join_request_view(&answer["joinRequest"])
    }

    pub(crate) async fn list_join_requests_impl(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<JoinRequestInfo>, MLSError> {
        let (session_token, canonical_dev_id, signer, _) =
            self.require_active_enrolled_session()?;
        let cid = CanonicalUuid::parse(conversation_id.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid conversationId: {e}")))?
            .to_string();
        let db = self.require_db_mls()?;
        let roster = stored_roster(db.backend(), &cid)?;
        chat_wire::require_active_admin(roster.as_ref(), &self.account_did, &cid)?;
        let sequencer_did = db
            .backend()
            .get_conversation(&cid)?
            .map(|c| c.sequencer_did)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.home_ds_did.clone());
        let resp = self
            .ds_signed_get(
                &session_token,
                &canonical_dev_id,
                "blue.catbird.chat.listJoinRequests",
                &[
                    ("actorDeviceId", canonical_dev_id.as_str()),
                    ("conversationId", cid.as_str()),
                ],
                &signer,
            )
            .await?;
        let requests = resp["requests"].as_array().ok_or_else(|| {
            MLSError::Cryptography("listJoinRequests missing requests array".into())
        })?;
        let table = stored_invite_links(db.backend(), &cid)?;
        let roster = stored_roster(db.backend(), &cid)?;
        let now_rfc3339 = chat_wire::now_rfc3339_millis();
        let mut peer_map = BTreeMap::new();
        let mut cached_dids = BTreeSet::new();
        let mut failed_dids = BTreeSet::new();
        let unique_req_dids: BTreeSet<String> = requests
            .iter()
            .filter_map(|view| {
                view.get("signedRedemption")?
                    .pointer("/body/actorDid")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect();
        let session_token_ref = session_token.as_str();
        let mut prefetch_stream = stream::iter(unique_req_dids)
            .map(|did| async move {
                let was_cached = self.fresh_cached_pds_device_keys(&did).is_some();
                let res = self
                    .verify_peer_device_keys_cached(session_token_ref, &did)
                    .await;
                (did, was_cached, res)
            })
            .buffer_unordered(MAX_CONCURRENT_PEER_VERIFICATIONS);
        while let Some((did, was_cached, res)) = prefetch_stream.next().await {
            match res {
                Ok(pairs) => {
                    if was_cached {
                        cached_dids.insert(did.clone());
                    }
                    peer_map.insert(did, pairs);
                }
                Err(_) => {
                    failed_dids.insert(did);
                }
            }
        }
        let mut out = Vec::with_capacity(requests.len());
        for view in requests {
            let verified = match (|| -> Option<(&Value, &str, &str)> {
                let sr = view.get("signedRedemption")?;
                let did = sr.pointer("/body/actorDid").and_then(Value::as_str)?;
                let dev = sr.pointer("/body/actorDeviceId").and_then(Value::as_str)?;
                Some((sr, did, dev))
            })() {
                Some((signed_redemption, req_did, req_dev)) if !failed_dids.contains(req_did) => {
                    if let Ok(req_key) = self
                        .pds_device_key_cached(&session_token, &mut peer_map, req_did, req_dev)
                        .await
                    {
                        let sig_res = match chat_wire::verify_signed_mutation_body_and_digest(
                            signed_redemption,
                            SignedMutationKind::InviteLinkRedemption,
                            &req_key,
                        ) {
                            Ok(v) => Ok(v),
                            Err(_) if cached_dids.remove(req_did) => {
                                match self
                                    .refresh_pds_device_key(
                                        &session_token,
                                        &mut peer_map,
                                        req_did,
                                        req_dev,
                                    )
                                    .await
                                {
                                    Ok(refreshed_key) => {
                                        chat_wire::verify_signed_mutation_body_and_digest(
                                            signed_redemption,
                                            SignedMutationKind::InviteLinkRedemption,
                                            &refreshed_key,
                                        )
                                    }
                                    Err(e) => Err(e),
                                }
                            }
                            Err(e) => Err(e),
                        };
                        sig_res
                            .and_then(|(verified_body, digest)| {
                                let view_digest = chat_wire::json_bytes(&view["redemptionDigest"])?;
                                if view_digest.as_slice() != digest {
                                    return Err(MLSError::Cryptography(
                                        "redemptionDigest mismatch".into(),
                                    ));
                                }
                                let link_id =
                                    verified_body["inviteLinkId"].as_str().ok_or_else(|| {
                                        MLSError::Cryptography("missing inviteLinkId".into())
                                    })?;
                                let link = table.active.get(link_id).ok_or_else(|| {
                                    MLSError::Cryptography("invite link not active".into())
                                })?;
                                let kp_ref = invite_link::verify_redemption_proof_against_link(
                                    &cid,
                                    &sequencer_did,
                                    &verified_body,
                                    link,
                                )?;
                                invite_link::verify_join_request_view_binding(
                                    &cid,
                                    view,
                                    &verified_body,
                                    kp_ref,
                                )?;
                                let already_pending = roster
                                    .as_ref()
                                    .and_then(|r| r.get(req_did))
                                    .is_some_and(|row| row["status"] == "pending");
                                let expected_mode = if already_pending {
                                    None
                                } else {
                                    Some(InviteLinkMode::ApprovalRequired)
                                };
                                link.check_redemption_policy(req_did, &now_rfc3339, expected_mode)?;
                                Ok(())
                            })
                            .is_ok()
                    } else {
                        false
                    }
                }
                _ => false,
            };
            out.push(parse_join_request_view(view, verified)?);
        }
        Ok(out)
    }

    pub(crate) async fn list_own_join_requests_impl(
        &self,
        include_resolved: bool,
    ) -> Result<Vec<OwnJoinRequestInfo>, MLSError> {
        let (session_token, canonical_dev_id, signer, _) =
            self.require_active_enrolled_session()?;
        let mut params = vec![("actorDeviceId", canonical_dev_id.as_str())];
        if include_resolved {
            params.push(("includeResolved", "true"));
        }
        let resp = self
            .ds_signed_get(
                &session_token,
                &canonical_dev_id,
                "blue.catbird.chat.listOwnJoinRequests",
                &params,
                &signer,
            )
            .await?;
        let requests = resp["requests"].as_array().ok_or_else(|| {
            MLSError::Cryptography("listOwnJoinRequests missing requests array".into())
        })?;
        requests.iter().map(parse_own_join_request_view).collect()
    }
}

#[wasm_bindgen]
impl WasmMlsClient {
    /// Create a zero-trust cryptographic group invite link (`Spec §5.2`, `§5.4`).
    #[wasm_bindgen(js_name = createInviteLink)]
    pub async fn create_invite_link(&self, input_js: JsValue) -> Result<JsValue, JsValue> {
        let input: CreateInviteLinkInput = serde_wasm_bindgen::from_value(input_js)
            .map_err(|e| JsValue::from_str(&format!("invalid CreateInviteLinkInput: {e}")))?;
        let out = self
            .create_invite_link_impl(input)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    /// Revoke an active group invite link (`Spec §5.4`, `I14`).
    #[wasm_bindgen(js_name = revokeInviteLink)]
    pub async fn revoke_invite_link(
        &self,
        conversation_id: String,
        invite_link_id: String,
    ) -> Result<(), JsValue> {
        self.revoke_invite_link_impl(&conversation_id, &invite_link_id)
            .await
            .map_err(mls_to_js_err)
    }

    /// Fetch and locally decrypt an invite link's public preview (`Spec §5.2`, `I14`).
    #[wasm_bindgen(js_name = previewInviteLink)]
    pub async fn preview_invite_link(
        &self,
        raw_url_or_fragment: String,
    ) -> Result<JsValue, JsValue> {
        let out = self
            .preview_invite_link_impl(&raw_url_or_fragment)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    /// List group invite links as an active admin, hydrating shareable `inviteUrl`s from
    /// local storage and `OwnerMailbox` (`Spec §5.3`).
    #[wasm_bindgen(js_name = listInviteLinks)]
    pub async fn list_invite_links(
        &self,
        conversation_id: String,
        include_revoked: bool,
    ) -> Result<JsValue, JsValue> {
        let out = self
            .list_invite_links_impl(&conversation_id, include_revoked)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    /// Redeem a group invite link on the caller's home delivery service (`D1`, `O13`, `Spec §5.4`).
    #[wasm_bindgen(js_name = redeemInviteLink)]
    pub async fn redeem_invite_link(
        &self,
        raw_url_or_fragment: String,
    ) -> Result<JsValue, JsValue> {
        let out = self
            .redeem_invite_link_impl(&raw_url_or_fragment)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    /// Approve or reject a pending `approvalRequired` join request (`Spec §5.4`, `§5.5`).
    #[wasm_bindgen(js_name = resolveJoinRequest)]
    pub async fn resolve_join_request(
        &self,
        conversation_id: String,
        join_request_id: String,
        approve: bool,
    ) -> Result<JsValue, JsValue> {
        let out = self
            .resolve_join_request_impl(&conversation_id, &join_request_id, approve)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    /// Withdraw one of this account's own pending `approvalRequired` join requests (`D1`, `O13`).
    #[wasm_bindgen(js_name = withdrawJoinRequest)]
    pub async fn withdraw_join_request(
        &self,
        conversation_id: String,
        sequencer_did: String,
        join_request_id: String,
    ) -> Result<JsValue, JsValue> {
        let out = self
            .withdraw_join_request_impl(&conversation_id, &sequencer_did, &join_request_id)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    /// List pending `approvalRequired` join requests for a group as an active admin (`D1`).
    #[wasm_bindgen(js_name = listJoinRequests)]
    pub async fn list_join_requests(&self, conversation_id: String) -> Result<JsValue, JsValue> {
        let out = self
            .list_join_requests_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    /// List this account's own `approvalRequired` join requests from its home DS (`D1`).
    #[wasm_bindgen(js_name = listOwnJoinRequests)]
    pub async fn list_own_join_requests(&self, include_resolved: bool) -> Result<JsValue, JsValue> {
        let out = self
            .list_own_join_requests_impl(include_resolved)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasm_client_sync::invite_sync_entry_steps;
    use catbird_mls::storage::driver_wasm::WasmAccountDb;
    use openmls_basic_credential::SignatureKeyPair;
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeSet, HashMap};
    use std::rc::Rc;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen(inline_js = r#"
let inviteOrigFetch;
let inviteMock = null;
export function installInviteFetchMock(configJson) {
  inviteOrigFetch = globalThis.fetch;
  inviteMock = { cfg: JSON.parse(configJson), urls: [], mailboxCalls: 0, dsCalls: 0 };
  globalThis.fetch = async (request) => {
    const url = typeof request === 'string' ? request : request.url;
    inviteMock.urls.push(url);
    if (url.includes('pds.catbird.test') && !url.includes('com.atproto.server.getServiceAuth')) {
      inviteMock.mailboxCalls += 1;
    } else if (!url.includes('pds.catbird.test')) {
      inviteMock.dsCalls += 1;
    }
    if (inviteMock.cfg.hangMs && inviteMock.cfg.hangMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, inviteMock.cfg.hangMs));
    }
    if (url.includes('com.atproto.server.getServiceAuth')) {
      const r = new Response(JSON.stringify({ token: 'service-auth-jwt' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
      Object.defineProperty(r, 'url', { value: url });
      return r;
    }
    if (inviteMock.cfg.oversizedBytes && inviteMock.cfg.oversizedBytes > 0) {
      const chunk = 'a'.repeat(inviteMock.cfg.oversizedBytes);
      const r = new Response(chunk, {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
      Object.defineProperty(r, 'url', { value: url });
      return r;
    }
    const routes = inviteMock.cfg.routes || {};
    for (const [needle, spec] of Object.entries(routes)) {
      if (url.includes(needle)) {
        const body = typeof spec.body === 'string' ? spec.body : JSON.stringify(spec.body);
        const r = new Response(body, {
          status: spec.status || 200,
          headers: { 'content-type': 'application/json' },
        });
        Object.defineProperty(r, 'url', { value: url });
        return r;
      }
    }
    throw new Error('unexpected invite mock fetch: ' + url);
  };
}
export function inviteMockMailboxCalls() { return inviteMock ? inviteMock.mailboxCalls : 0; }
export function inviteMockDsCalls() { return inviteMock ? inviteMock.dsCalls : 0; }
export function restoreInviteFetchMock() {
  if (inviteOrigFetch) {
    globalThis.fetch = inviteOrigFetch;
    inviteOrigFetch = null;
  }
  inviteMock = null;
}
"#)]
    extern "C" {
        fn installInviteFetchMock(config_json: &str);
        fn inviteMockMailboxCalls() -> u32;
        fn inviteMockDsCalls() -> u32;
        fn restoreInviteFetchMock();
    }

    struct RestoreInviteFetch;
    impl Drop for RestoreInviteFetch {
        fn drop(&mut self) {
            restoreInviteFetchMock();
        }
    }

    fn seed_roster(tx: &impl WasmSqlBackend, cid: &str, roster: &Value) -> Result<(), MLSError> {
        tx.put_account_meta(
            &chat_wire::conversation_roster_key(cid),
            &serde_json::to_string(roster)?,
            1,
        )
    }

    fn make_test_client(account_did: &str, home_ds_endpoint: &str) -> WasmMlsClient {
        let conn =
            Rc::new(crate::sqlite_conn::SqliteConn::open_in_memory(&"00".repeat(32)).unwrap());
        let db = WasmAccountDb::new(conn);
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
        let signer_bytes = serde_json::to_vec(&signer).unwrap();
        db.write_tx(|tx| {
            tx.put_labyrinth_state("device_signer_json", &signer_bytes, 1)?;
            tx.put_account_meta("auth_generation", "1", 1)?;
            tx.put_account_meta("device_pending_approval", "false", 1)
        })
        .unwrap();
        WasmMlsClient {
            account_did: account_did.to_owned(),
            account_did_hash: "00".repeat(16),
            device_id: "33333333-4444-4555-8666-777777777777".to_owned(),
            home_ds_did: "did:web:chat.catbird.blue".to_owned(),
            home_ds_endpoint: home_ds_endpoint.to_owned(),
            pds_endpoint: "https://pds.catbird.test".to_owned(),
            auth_token: RefCell::new(Some(zeroize::Zeroizing::new("session-token".to_owned()))),
            petrel_auth: RefCell::new(None),
            http: reqwest::Client::new(),
            db: Some(db),
            pending_otc_initiator: RefCell::new(None),
            pending_otc_offer_digits: RefCell::new(None),
            room_sync: Default::default(),
            did_verify_locks: crate::wasm_client::DidVerifyLocks::default(),
            archive_flush: Rc::new(futures_util::lock::Mutex::new(())),
            recovery_changes: Rc::new(futures_util::lock::Mutex::new(())),
            epoch_roster_cache: RefCell::new(HashMap::new()),
            peer_floor_cache: Rc::new(RefCell::new(HashMap::new())),
            peer_floor_group_loads: Rc::new(Cell::new(0)),
            last_read_states: RefCell::new(HashMap::new()),
            service_auth_pool: Rc::new(RefCell::new(
                crate::wasm_client::ServiceAuthTokenPool::default(),
            )),
            space_credential_cache: Rc::new(RefCell::new(HashMap::new())),
            pds_device_key_cache: Rc::new(RefCell::new(HashMap::new())),
            archive_gateway_generation: Rc::new(Cell::new(0)),
            archive_gateway: Rc::new(RefCell::new(None)),
            mailbox_session: Rc::new(futures_util::lock::Mutex::new(None)),
            platform_change_observer: Rc::new(RefCell::new(None)),
            reported_unrecognized_own_devices: Rc::new(RefCell::new(BTreeSet::new())),
            local_state_was_reset: false,
            pending_erasure_db_path: None,
            session_member_did: Rc::new(RefCell::new(None)),
            channel_send_holds: Default::default(),
        }
    }

    fn seed_active_group(client: &WasmMlsClient, cid: &str, roster: Option<&Value>) {
        let group_id = [7u8; 16];
        let row = ConversationRow {
            conversation_id: cid.into(),
            group_id: group_id.to_vec(),
            generation: 1,
            epoch: 0,
            last_seq: 10,
            sequencer_did: "did:web:chat.catbird.blue".into(),
            space_uri: None,
            title: Some("Group".into()),
            unread_count: 0,
            updated_at_ms: 1,
        };
        let coords = json!({
            "conversationId": cid,
            "groupId": {"$bytes": STANDARD.encode(group_id)},
            "groupContextHash": {"$bytes": STANDARD.encode([7; 32])},
            "confirmationTag": {"$bytes": STANDARD.encode([8; 32])},
            "generation": 1,
            "epoch": 0,
            "stateVersion": 4,
            "lifecycle": "active",
        });
        client
            .require_db_mls()
            .unwrap()
            .write_tx(|tx| {
                tx.upsert_conversation(&row)?;
                tx.put_account_meta(
                    &format!("conversation_coords:{cid}"),
                    &serde_json::to_string(&coords)?,
                    1,
                )?;
                if let Some(roster) = roster {
                    seed_roster(tx, cid, roster)?;
                }
                Ok(())
            })
            .unwrap();
    }

    #[wasm_bindgen_test]
    fn invite_response_skips_a_verified_echo_or_later_commit() {
        let conn = crate::sqlite_conn::SqliteConn::open_in_memory(&"00".repeat(32)).unwrap();
        let db = WasmAccountDb::new(conn);
        let cid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let actor = "did:plc:actor";
        let key = format!("conversation_coords:{cid}");
        let group_id = [7; 16];
        let mut row = ConversationRow {
            conversation_id: cid.into(),
            group_id: group_id.to_vec(),
            generation: 1,
            epoch: 0,
            last_seq: 10,
            sequencer_did: "did:web:chat.catbird.blue".into(),
            space_uri: None,
            title: None,
            unread_count: 0,
            updated_at_ms: 1,
        };
        let prior = json!({
            "conversationId": cid,
            "groupId": {"$bytes": STANDARD.encode(group_id)},
            "groupContextHash": {"$bytes": STANDARD.encode([7; 32])},
            "confirmationTag": {"$bytes": STANDARD.encode([8; 32])},
            "generation": 1, "epoch": 0, "stateVersion": 4, "lifecycle": "active",
        });
        let mut next = prior.clone();
        next["stateVersion"] = json!(5);
        let admin_roster = json!({
            actor: { "status": "active", "role": "admin" }
        });
        db.write_tx(|tx| {
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(&key, &serde_json::to_string(&prior)?, 1)?;
            seed_roster(tx, cid, &admin_roster)?;
            assert!(invite_response_conversation(tx, cid, &prior, &next, 11, actor)?.is_some());
            Ok(())
        })
        .unwrap();

        db.write_tx(|tx| {
            // The response's coordinates were applied while its contiguous cursor was held.
            tx.put_account_meta(&key, &serde_json::to_string(&next)?, 2)?;
            assert!(invite_response_conversation(tx, cid, &prior, &next, 11, actor)?.is_none());
            assert!(!invite_sync_entry_steps(
                tx, &row, 11, &prior, &next, actor, true
            )?);

            // A cursor behind the response does not justify accepting different coordinates.
            let mut different = next.clone();
            different["groupContextHash"] = json!({"$bytes": STANDARD.encode([9; 32])});
            tx.put_account_meta(&key, &serde_json::to_string(&different)?, 2)?;
            assert!(invite_response_conversation(tx, cid, &prior, &next, 11, actor).is_err());

            // Ordinary sync consumed the echo and then verified a peer's next MLS Commit.
            let mut newer = next.clone();
            newer["stateVersion"] = json!(6);
            newer["epoch"] = json!(1);
            row.last_seq = 12;
            row.epoch = 1;
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(&key, &serde_json::to_string(&newer)?, 3)?;
            assert!(invite_response_conversation(tx, cid, &prior, &next, 11, actor)?.is_none());
            assert!(!invite_sync_entry_steps(
                tx, &row, 11, &prior, &next, actor, true
            )?);
            assert_eq!(
                serde_json::from_str::<Value>(&tx.get_account_meta(&key)?.unwrap())?,
                newer
            );
            Ok(())
        })
        .unwrap();
    }

    #[wasm_bindgen_test]
    async fn invite_admin_guards_reject_missing_roster_and_non_admins() {
        let cid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let actor = "did:plc:abcdefghijklmnopqrstuvwx";
        let client = make_test_client(actor, "https://ds.catbird.test");

        // Missing roster fails closed with RosterUnverified across all admin entry points.
        seed_active_group(&client, cid, None);
        assert!(matches!(
            client.require_active_group_for_invite_admin(cid),
            Err(MLSError::RosterUnverified { .. })
        ));
        assert!(matches!(
            client.list_invite_links_impl(cid, false).await,
            Err(MLSError::RosterUnverified { .. })
        ));
        assert!(matches!(
            client.list_join_requests_impl(cid).await,
            Err(MLSError::RosterUnverified { .. })
        ));

        let prior = client.local_coordinates(cid).unwrap().unwrap();
        let mut next = prior.clone();
        next["stateVersion"] = json!(5);
        client
            .require_db_mls()
            .unwrap()
            .write_tx(|tx| {
                assert!(matches!(
                    invite_response_conversation(tx, cid, &prior, &next, 11, actor),
                    Err(MLSError::RosterUnverified { .. })
                ));
                Ok(())
            })
            .unwrap();

        // Non-admin active member fails closed with InsufficientPermissions.
        let member_roster = json!({
            actor: { "status": "active", "role": "member" }
        });
        seed_active_group(&client, cid, Some(&member_roster));
        assert!(matches!(
            client.require_active_group_for_invite_admin(cid),
            Err(MLSError::InsufficientPermissions { .. })
        ));
        assert!(matches!(
            client.list_invite_links_impl(cid, false).await,
            Err(MLSError::InsufficientPermissions { .. })
        ));
        assert!(matches!(
            client.list_join_requests_impl(cid).await,
            Err(MLSError::InsufficientPermissions { .. })
        ));
        client
            .require_db_mls()
            .unwrap()
            .write_tx(|tx| {
                assert!(matches!(
                    invite_response_conversation(tx, cid, &prior, &next, 11, actor),
                    Err(MLSError::InsufficientPermissions { .. })
                ));
                Ok(())
            })
            .unwrap();

        // Active admin passes require_active_group_for_invite_admin and invite_response_conversation.
        let admin_roster = json!({
            actor: { "status": "active", "role": "admin" }
        });
        seed_active_group(&client, cid, Some(&admin_roster));
        assert!(client.require_active_group_for_invite_admin(cid).is_ok());
        client
            .require_db_mls()
            .unwrap()
            .write_tx(|tx| {
                assert!(invite_response_conversation(tx, cid, &prior, &next, 11, actor)?.is_some());
                Ok(())
            })
            .unwrap();
    }

    #[wasm_bindgen_test]
    async fn list_invite_links_reconciles_against_local_state_and_skips_revoked_hydration() {
        let cid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let actor = "did:plc:abcdefghijklmnopqrstuvwx";
        let revoked_id = "11111111-2222-4333-8444-555555555555";
        let active_id = "22222222-3333-4444-8555-666666666666";
        let revoked_secret = [3u8; 32];
        let active_secret = [4u8; 32];
        let revoked_keys = invite_link::derive_invite_link_keys(&revoked_secret);
        let active_keys = invite_link::derive_invite_link_keys(&active_secret);

        let client = make_test_client(actor, "https://ds.catbird.test");
        let admin_roster = json!({
            actor: { "status": "active", "role": "admin" }
        });
        seed_active_group(&client, cid, Some(&admin_roster));

        // Seed only `active_id` in verified local state (revoked_id is absent / locally revoked),
        // and leave a stale local secret for revoked_id to ensure it is never exposed.
        let revoked_rec = AdminInviteLinkSecretRecord::new(
            revoked_id.into(),
            cid.into(),
            "did:web:chat.catbird.blue".into(),
            &revoked_secret,
            "2026-12-02T11:00:00.000Z".into(),
        )
        .unwrap();
        let active_rec = AdminInviteLinkSecretRecord::new(
            active_id.into(),
            cid.into(),
            "did:web:chat.catbird.blue".into(),
            &active_secret,
            "2026-12-02T11:00:00.000Z".into(),
        )
        .unwrap();
        client
            .require_db_mls()
            .unwrap()
            .write_tx(|tx| {
                let mut table = stored_invite_links(tx, cid)?;
                table.apply_link_created(
                    VerifiedActiveInviteLink {
                        invite_link_id: active_id.into(),
                        invite_public_key: active_keys.public_key,
                        mode: InviteLinkMode::Open,
                        allowed_dids: None,
                        max_uses: None,
                        use_count: 0,
                        expires_at: None,
                        created_seq: 1,
                        denied_did_hashes_after_created_seq: Vec::new(),
                    },
                    None,
                )?;
                store_invite_links(tx, cid, &table, 1)?;
                tx.put_account_meta(
                    &invite_link::local_invite_link_secret_key(revoked_id),
                    &serde_json::to_string(&revoked_rec)?,
                    1,
                )?;
                tx.put_account_meta(
                    &invite_link::local_invite_link_secret_key(active_id),
                    &serde_json::to_string(&active_rec)?,
                    1,
                )
            })
            .unwrap();

        let ds_response = json!({
            "links": [
                {
                    "inviteLinkId": revoked_id,
                    "conversationId": cid,
                    "generation": 1,
                    "createdSeq": 1,
                    "createdByDid": actor,
                    "createdByDeviceId": client.device_id,
                    "inviteKeyId": revoked_keys.key_id,
                    "invitePublicKey": { "$bytes": STANDARD.encode(revoked_keys.public_key) },
                    "mode": "open",
                    "useCount": 0,
                    "status": "active",
                    "createdAt": "2026-12-02T11:00:00.000Z"
                },
                {
                    "inviteLinkId": active_id,
                    "conversationId": cid,
                    "generation": 1,
                    "createdSeq": 2,
                    "createdByDid": actor,
                    "createdByDeviceId": client.device_id,
                    "inviteKeyId": active_keys.key_id,
                    "invitePublicKey": { "$bytes": STANDARD.encode(active_keys.public_key) },
                    "mode": "open",
                    "useCount": 0,
                    "status": "active",
                    "createdAt": "2026-12-02T11:00:00.000Z"
                }
            ]
        });
        let mock_cfg = json!({
            "routes": {
                "blue.catbird.chat.listInviteLinks": { "status": 200, "body": ds_response }
            }
        });
        installInviteFetchMock(&mock_cfg.to_string());
        let _restore = RestoreInviteFetch;

        // With include_revoked = false: revoked link is omitted, active link retains invite_url,
        // and OwnerMailbox hydration on PDS is never triggered.
        let active_only = client.list_invite_links_impl(cid, false).await.unwrap();
        assert_eq!(active_only.len(), 1);
        assert_eq!(active_only[0].invite_link_id, active_id);
        assert_eq!(active_only[0].status, "active");
        assert!(active_only[0].invite_url.is_some());
        assert_eq!(inviteMockMailboxCalls(), 0);

        // Even when the revoked link has no local secret at all, claiming it is active must not
        // trigger OwnerMailbox hydration.
        client
            .require_db_mls()
            .unwrap()
            .write_tx(|tx| {
                tx.delete_account_meta(&invite_link::local_invite_link_secret_key(revoked_id))
            })
            .unwrap();

        // With include_revoked = true: revoked link cannot appear as active and omits invite_url.
        let all_links = client.list_invite_links_impl(cid, true).await.unwrap();
        assert_eq!(all_links.len(), 2);
        let revoked_entry = all_links
            .iter()
            .find(|l| l.invite_link_id == revoked_id)
            .unwrap();
        assert_eq!(revoked_entry.status, "revoked");
        assert!(revoked_entry.invite_url.is_none());
        assert_eq!(inviteMockMailboxCalls(), 0);
    }

    #[wasm_bindgen_test]
    fn redeem_join_request_binding_rejects_mismatched_fields_and_digest() {
        let cid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let link_id = "11111111-2222-4333-8444-555555555555";
        let recovery_id = "22222222-3333-4444-8555-666666666666";
        let jr_id = "33333333-4444-4555-8666-777777777777";
        let actor_did = "did:plc:abcdefghijklmnopqrstuvwx";
        let actor_dev = "44444444-5555-4666-8777-888888888888";
        let kp_ref = [0x42u8; 32];
        let request_digest = [0x99u8; 32];

        let verified_body = json!({
            "conversationId": cid,
            "inviteLinkId": link_id,
            "actorDid": actor_did,
            "actorDeviceId": actor_dev,
            "recoveryRequestId": recovery_id,
        });
        let valid_view = json!({
            "joinRequestId": jr_id,
            "conversationId": cid,
            "inviteLinkId": link_id,
            "requesterDid": actor_did,
            "requesterDeviceId": actor_dev,
            "recoveryRequestId": recovery_id,
            "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
            "redemptionDigest": { "$bytes": STANDARD.encode(request_digest) },
            "status": "pending",
            "requestedAt": "2026-12-02T11:00:00.000Z",
            "expiresAt": "2026-12-09T11:00:00.000Z",
        });

        let ok = parse_and_verify_redeem_join_request_view(
            cid,
            &valid_view,
            &verified_body,
            kp_ref,
            request_digest,
        )
        .unwrap();
        assert!(ok.verified_redemption);
        assert_eq!(ok.join_request_id, jr_id);

        // Mutating any bound field or redemptionDigest must fail closed.
        let mutations: Vec<(&str, Value)> = vec![
            (
                "conversationId",
                json!("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff"),
            ),
            (
                "inviteLinkId",
                json!("99999999-8888-4777-8666-555555555555"),
            ),
            ("requesterDid", json!("did:plc:zzzzzzzzzzzzzzzzzzzzzzzz")),
            (
                "recoveryRequestId",
                json!("88888888-7777-4666-8555-444444444444"),
            ),
            (
                "keyPackageRef",
                json!({ "$bytes": STANDARD.encode([0x11u8; 32]) }),
            ),
            (
                "redemptionDigest",
                json!({ "$bytes": STANDARD.encode([0x22u8; 32]) }),
            ),
        ];
        for (field, bad_value) in mutations {
            let mut tampered = valid_view.clone();
            tampered[field] = bad_value;
            assert!(
                parse_and_verify_redeem_join_request_view(
                    cid,
                    &tampered,
                    &verified_body,
                    kp_ref,
                    request_digest,
                )
                .is_err(),
                "expected tampered field `{field}` to fail binding verification"
            );
        }
    }

    #[wasm_bindgen_test]
    async fn redeem_invite_link_impl_rejects_mismatched_join_requested_view() {
        let cid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let link_id = "11111111-2222-4333-8444-555555555555";
        let jr_id = "33333333-4444-4555-8666-777777777777";
        let actor_did = "did:plc:abcdefghijklmnopqrstuvwx";
        let sequencer_did = "did:web:chat.catbird.blue";
        let secret = [0x77u8; 32];
        let keys = invite_link::derive_invite_link_keys(&secret);
        let preview = invite_link::encrypt_invite_preview(
            &keys.preview_key,
            &[0x12u8; 12],
            link_id,
            sequencer_did,
            &InviteLinkPreviewPlaintext {
                conversation_id: cid.into(),
                title: "Approval Group".into(),
                description: None,
                inviter_handle: None,
            },
        )
        .unwrap();
        let invite_url =
            invite_link::encode_invite_link_url(link_id, &secret, sequencer_did).unwrap();

        let client = make_test_client(actor_did, "https://ds.catbird.test");
        let preview_resp = json!({
            "active": true,
            "mode": "approvalRequired",
            "encryptedPreview": { "$bytes": STANDARD.encode(&preview.ciphertext) },
            "previewNonce": { "$bytes": STANDARD.encode(preview.nonce) },
            "memberCount": 2,
            "restrictedByAllowlist": false,
        });
        // Server returns a spoofed joinRequest whose recoveryRequestId and keyPackageRef do not
        // match the signed redemption request.
        let spoofed_redeem_resp = json!({
            "outcome": "joinRequested",
            "joinRequest": {
                "joinRequestId": jr_id,
                "conversationId": cid,
                "inviteLinkId": link_id,
                "requesterDid": actor_did,
                "requesterDeviceId": client.device_id,
                "recoveryRequestId": "99999999-8888-4777-8666-555555555555",
                "keyPackageRef": { "$bytes": STANDARD.encode([0xAAu8; 32]) },
                "status": "pending",
                "requestedAt": "2026-12-02T11:00:00.000Z",
                "expiresAt": "2026-12-09T11:00:00.000Z",
            }
        });
        let mock_cfg = json!({
            "routes": {
                "blue.catbird.chat.getInviteLinkPreview": { "status": 200, "body": preview_resp },
                "blue.catbird.chat.redeemInviteLink": { "status": 200, "body": spoofed_redeem_resp },
            }
        });
        installInviteFetchMock(&mock_cfg.to_string());
        let _restore = RestoreInviteFetch;

        let err = client
            .redeem_invite_link_impl(&invite_url)
            .await
            .unwrap_err();
        assert!(
            matches!(err, MLSError::Cryptography(_)),
            "expected Cryptography binding failure, got: {err}"
        );
    }

    #[wasm_bindgen_test]
    async fn preview_invite_link_rejects_malformed_did_web_and_enforces_http_bounds() {
        let link_id = "11111111-2222-4333-8444-555555555555";
        let secret = [0x55u8; 32];

        // Valid production did:web host is accepted without percent-decoding.
        let good_url = preview_invite_link_url("", link_id, "did:web:chat.catbird.blue").unwrap();
        assert!(good_url.starts_with(
            "https://chat.catbird.blue/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId="
        ));

        // Reject percent-encoded ports, raw ports, paths, userinfo, IP literals, single-label,
        // and reserved TLDs.
        let bad_dids = [
            "did:web:chat.catbird.blue%3A8443",
            "did:web:chat.catbird.blue%3a443",
            "did:web:chat.catbird.blue:8443",
            "did:web:chat.catbird.blue:path",
            "did:web:chat.catbird.blue/path",
            "did:web:user@chat.catbird.blue",
            "did:web:127.0.0.1",
            "did:web:[::1]",
            "did:web:localhost",
            "did:web:ds.localhost",
            "did:web:ds.local",
            "did:web:ds.internal",
            "did:web:ds.test",
            "did:web:ds.example",
            "did:web:ds.onion",
            "did:web:ds.arpa",
            "did:web:ds.alt",
            "did:web:ds.invalid",
            "did:web:Chat.Catbird.Blue",
            "did:web:chat.catbird.blue.",
        ];
        for bad_did in bad_dids {
            assert!(
                preview_invite_link_url("", link_id, bad_did).is_err(),
                "expected malformed did:web host `{bad_did}` to be rejected"
            );
        }

        // Enforce 2xx response size cap via preview_invite_link_impl -> send_bounded_http.
        let client = make_test_client("did:plc:abcdefghijklmnopqrstuvwx", "");
        let invite_url =
            invite_link::encode_invite_link_url(link_id, &secret, "did:web:chat.catbird.blue")
                .unwrap();
        let oversized_cfg = json!({
            "oversizedBytes": MAX_INVITE_PREVIEW_RESPONSE_BYTES + 1024
        });
        installInviteFetchMock(&oversized_cfg.to_string());
        let _restore = RestoreInviteFetch;
        let err = client
            .preview_invite_link_impl(&invite_url)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("exceeded") || err.to_string().contains("too large"),
            "unexpected oversized error: {err}"
        );

        // Enforce timeout via send_bounded_http on fetch_invite_link_preview_json.
        let hang_cfg = json!({ "hangMs": 500 });
        installInviteFetchMock(&hang_cfg.to_string());
        let timeout_err = client
            .fetch_invite_link_preview_json(
                "https://chat.catbird.blue/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId=test",
                25,
            )
            .await
            .unwrap_err();
        assert!(
            timeout_err
                .to_string()
                .to_ascii_lowercase()
                .contains("timed out"),
            "unexpected timeout error: {timeout_err}"
        );
    }

    #[wasm_bindgen_test]
    fn terminal_expiry_discards_only_the_matching_uncommitted_secret() {
        let conn = crate::sqlite_conn::SqliteConn::open_in_memory(&"00".repeat(32)).unwrap();
        let db = WasmAccountDb::new(conn);
        let cid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let link = "11111111-2222-4333-8444-555555555555";
        let other = "22222222-3333-4444-8555-666666666666";
        let stage_key = invite_link::pending_invite_link_create_key(cid);
        let secret_key = invite_link::local_invite_link_secret_key(link);
        let other_key = invite_link::local_invite_link_secret_key(other);
        let secret = AdminInviteLinkSecretRecord::new(
            link.into(),
            cid.into(),
            "did:web:chat.catbird.blue".into(),
            &[9; 32],
            "2026-12-02T11:00:00.000Z".into(),
        )
        .unwrap();
        let stage = invite_link::PendingInviteLinkCreate {
            prior: json!({}),
            next: json!({}),
            actor_did: "did:plc:actor".into(),
            actor_device_id: other.into(),
            auth_generation: 1,
            key_id: "key".into(),
            mode: "open".into(),
            allowed_dids: None,
            max_uses: None,
            expires_at: None,
            replace_id: None,
            title: "Group".into(),
            description: None,
            inviter_handle: None,
            invite_link_id: link.into(),
            secret_record: secret.clone(),
            submitted: json!({}),
        };
        db.write_tx(|tx| {
            tx.put_account_meta(&stage_key, &serde_json::to_string(&stage)?, 1)?;
            tx.put_account_meta(&secret_key, &serde_json::to_string(&secret)?, 1)?;
            tx.put_account_meta(&other_key, "{}", 1)
        })
        .unwrap();

        db.write_tx(|tx| discard_expired_invite_create(tx, cid, other, 2))
            .unwrap();
        assert!(db.backend().get_account_meta(&stage_key).unwrap().is_some());
        assert!(db.backend().get_account_meta(&other_key).unwrap().is_some());
        db.write_tx(|tx| discard_expired_invite_create(tx, cid, link, 3))
            .unwrap();
        assert!(db.backend().get_account_meta(&stage_key).unwrap().is_none());
        assert!(db
            .backend()
            .get_account_meta(&secret_key)
            .unwrap()
            .is_none());
        assert!(db.backend().get_account_meta(&other_key).unwrap().is_some());

        db.write_tx(|tx| {
            let mut table = stored_invite_links(tx, cid)?;
            table.apply_link_created(
                VerifiedActiveInviteLink {
                    invite_link_id: link.into(),
                    invite_public_key: invite_link::derive_invite_link_keys(&[9; 32]).public_key,
                    mode: InviteLinkMode::Open,
                    allowed_dids: None,
                    max_uses: None,
                    use_count: 0,
                    expires_at: None,
                    created_seq: 1,
                    denied_did_hashes_after_created_seq: Vec::new(),
                },
                None,
            )?;
            store_invite_links(tx, cid, &table, 4)?;
            tx.put_account_meta(&stage_key, &serde_json::to_string(&stage)?, 4)?;
            tx.put_account_meta(&secret_key, &serde_json::to_string(&secret)?, 4)
        })
        .unwrap();
        db.write_tx(|tx| discard_expired_invite_create(tx, cid, link, 5))
            .unwrap();
        assert!(db.backend().get_account_meta(&stage_key).unwrap().is_none());
        assert!(db
            .backend()
            .get_account_meta(&secret_key)
            .unwrap()
            .is_some());
    }

    #[wasm_bindgen_test]
    fn invite_secret_upload_queue_survives_failure_and_cancels_on_revoke() {
        let conn = crate::sqlite_conn::SqliteConn::open_in_memory(&"00".repeat(32)).unwrap();
        let db = WasmAccountDb::new(conn);
        let pending = "11111111-2222-4333-8444-555555555555";
        let other = "22222222-3333-4444-8555-666666666666";
        let pending_secret = invite_link::local_invite_link_secret_key(pending);
        db.write_tx(|tx| {
            tx.put_account_meta(&pending_secret, "{}", 1)?;
            queue_invite_secret_upload(tx, pending, 1)?;
            queue_invite_secret_upload(tx, other, 1)
        })
        .unwrap();

        let failed = db.write_tx::<()>(|tx| {
            remove_invite_secret_upload(tx, pending, 2)?;
            Err(MLSError::Internal("interrupted update".into()))
        });
        assert!(failed.is_err());
        assert!(pending_invite_secret_uploads(db.backend())
            .unwrap()
            .contains(pending));

        db.write_tx(|tx| forget_local_invite_secret(tx, pending, 3))
            .unwrap();
        assert!(db
            .backend()
            .get_account_meta(&pending_secret)
            .unwrap()
            .is_none());
        assert_eq!(
            pending_invite_secret_uploads(db.backend()).unwrap(),
            BTreeSet::from([other.to_owned()])
        );
    }
}

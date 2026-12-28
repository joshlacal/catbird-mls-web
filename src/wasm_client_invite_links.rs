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

const INVITE_JOIN_KP_LIFETIME_SECS: u64 = 29 * 86_400;
const PENDING_INVITE_SECRET_UPLOADS: &str = "pending_invite_secret_uploads";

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

fn to_js_val<T: serde::Serialize>(val: &T) -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(val).map_err(|e| JsValue::from_str(&e.to_string()))
}

fn random_array<const N: usize>() -> Result<[u8; N], MLSError> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out)
        .map_err(|e| MLSError::Cryptography(format!("getrandom failed: {e}")))?;
    Ok(out)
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
            String,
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

    fn require_active_group_for_invite_admin(
        &self,
        cid: &str,
    ) -> Result<(String, Value, Option<String>, Option<String>), MLSError> {
        CanonicalUuid::parse(cid)
            .map_err(|e| MLSError::invalid_input(format!("invalid conversationId: {e}")))?;
        let backend = self.require_db_mls()?.backend();
        let convo = backend
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::InvalidState("ConversationNotFound".into()))?;
        if backend
            .get_account_meta(&format!("conversation_kind:{cid}"))?
            .as_deref()
            == Some("direct")
        {
            return Err(MLSError::InvalidState(
                "DirectParticipantMutationForbidden".into(),
            ));
        }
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

        if let Some(max_uses) = input.max_uses {
            if !(1..=invite_link::MAX_INVITE_LINK_USES as u32).contains(&max_uses) {
                return Err(MLSError::invalid_input("maxUses must be in 1..=100"));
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
            let Some(conversation) = invite_response_conversation(tx, cid, &prior, &next, seq)?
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

        parse_invite_link_view(&answer["inviteLink"], &sequencer_did, Some(invite_url))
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
            let Some(conversation) = invite_response_conversation(tx, cid, &prior, &next, seq)?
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

    pub(crate) async fn preview_invite_link_impl(
        &self,
        raw_url_or_fragment: &str,
    ) -> Result<InviteLinkPreviewInfo, MLSError> {
        let parsed = parse_url_or_fragment(raw_url_or_fragment)?;
        let keys = invite_link::derive_invite_link_keys(&parsed.invite_secret);

        let base = self.ds_base();
        let url = if !base.is_empty() {
            format!(
                "{base}/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}&sequencerDid={}",
                chat_wire::urlencode_form_component(&parsed.invite_link_id),
                chat_wire::urlencode_form_component(&parsed.sequencer_did),
            )
        } else if let Some(host) = parsed.sequencer_did.strip_prefix("did:web:") {
            let host_decoded = host.replace("%3A", ":").replace("%3a", ":");
            format!(
                "https://{host_decoded}/xrpc/blue.catbird.chat.getInviteLinkPreview?inviteLinkId={}",
                chat_wire::urlencode_form_component(&parsed.invite_link_id),
            )
        } else {
            return Err(MLSError::invalid_input(
                "home_ds_endpoint is required to preview a did:plc sequencer invite link",
            ));
        };

        let resp = self
            .http
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| MLSError::Internal(format!("GET getInviteLinkPreview failed: {e}")))?;
        let status = resp.status().as_u16();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| MLSError::Internal(format!("read getInviteLinkPreview body: {e}")))?
            .to_vec();
        if !(200..300).contains(&status) {
            return Err(MLSError::Internal(format!(
                "GET blue.catbird.chat.getInviteLinkPreview returned HTTP {status}: {}",
                String::from_utf8_lossy(&bytes)
            )));
        }
        let val: Value = serde_json::from_slice(&bytes)
            .map_err(|e| MLSError::Internal(format!("parse getInviteLinkPreview response: {e}")))?;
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

        let mut secret_by_id: BTreeMap<String, AdminInviteLinkSecretRecord> = BTreeMap::new();
        let mut missing_active_secret = false;
        for view in links {
            let Some(id) = view["inviteLinkId"].as_str() else {
                continue;
            };
            if let Some(raw) = db
                .backend()
                .get_account_meta(&invite_link::local_invite_link_secret_key(id))?
            {
                if let Ok(rec) = serde_json::from_str::<AdminInviteLinkSecretRecord>(&raw) {
                    secret_by_id.insert(id.to_owned(), rec);
                    continue;
                }
            }
            if view["status"].as_str() == Some("active")
                && view["createdByDid"].as_str() == Some(self.account_did.as_str())
            {
                missing_active_secret = true;
            }
        }

        if missing_active_secret {
            if let Ok(mailbox_records) = self.list_owner_mailbox_invite_link_secrets_impl().await {
                let ts = now_ms();
                let mut to_cache = Vec::new();
                for rec in mailbox_records {
                    if rec.conversation_id == cid {
                        if !secret_by_id.contains_key(&rec.invite_link_id) {
                            to_cache.push(rec.clone());
                        }
                        secret_by_id.insert(rec.invite_link_id.clone(), rec);
                    }
                }
                if !to_cache.is_empty() {
                    let _ = db.write_tx(|tx| {
                        for rec in &to_cache {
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

        let mut out = Vec::with_capacity(links.len());
        for view in links {
            let invite_url = view["inviteLinkId"]
                .as_str()
                .and_then(|id| secret_by_id.get(id))
                .and_then(|rec| {
                    let expected_pk = chat_wire::json_bytes(&view["invitePublicKey"]).ok()?;
                    let secret = rec.invite_secret_bytes().ok()?;
                    let derived = invite_link::derive_invite_link_keys(&secret);
                    if derived.public_key.as_slice() != expected_pk.as_slice() {
                        return None;
                    }
                    rec.invite_url().ok()
                });
            out.push(parse_invite_link_view(view, &sequencer_did, invite_url)?);
        }
        Ok(out)
    }

    pub(crate) async fn redeem_invite_link_impl(
        &self,
        raw_url_or_fragment: &str,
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

        // D1: ALWAYS submit to caller's home DS.
        let resp_bytes = self
            .ds_post_json(
                &session_token,
                "blue.catbird.chat.redeemInviteLink",
                wire_body,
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
                let jr = parse_join_request_view(&answer["joinRequest"], true)?;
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
        let req_was_cached = self.fresh_cached_pds_device_keys(req_did).is_some();
        let req_key = self
            .pds_device_key(&session_token, &mut peer_map, req_did, req_dev)
            .await?;
        let (verified_redemption, redemption_digest) =
            match chat_wire::verify_signed_mutation_body_and_digest(
                signed_redemption,
                SignedMutationKind::InviteLinkRedemption,
                &req_key,
            ) {
                Ok(v) => v,
                Err(_) if req_was_cached => {
                    let refreshed_key = self
                        .refresh_pds_device_key(&session_token, &mut peer_map, req_did, req_dev)
                        .await?;
                    chat_wire::verify_signed_mutation_body_and_digest(
                        signed_redemption,
                        SignedMutationKind::InviteLinkRedemption,
                        &refreshed_key,
                    )?
                }
                Err(e) => return Err(e),
            };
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
            let Some(conversation) = invite_response_conversation(tx, cid, &prior, &next, seq)?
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
                    .verify_peer_device_keys_via_pds(session_token_ref, &did)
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
                        .pds_device_key(&session_token, &mut peer_map, req_did, req_dev)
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
    use wasm_bindgen_test::wasm_bindgen_test;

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
        db.write_tx(|tx| {
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(&key, &serde_json::to_string(&prior)?, 1)?;
            assert!(invite_response_conversation(tx, cid, &prior, &next, 11)?.is_some());
            Ok(())
        })
        .unwrap();

        db.write_tx(|tx| {
            // The response's coordinates were applied while its contiguous cursor was held.
            tx.put_account_meta(&key, &serde_json::to_string(&next)?, 2)?;
            assert!(invite_response_conversation(tx, cid, &prior, &next, 11)?.is_none());
            assert!(!invite_sync_entry_steps(
                tx, &row, 11, &prior, &next, actor, true
            )?);

            // A cursor behind the response does not justify accepting different coordinates.
            let mut different = next.clone();
            different["groupContextHash"] = json!({"$bytes": STANDARD.encode([9; 32])});
            tx.put_account_meta(&key, &serde_json::to_string(&different)?, 2)?;
            assert!(invite_response_conversation(tx, cid, &prior, &next, 11).is_err());

            // Ordinary sync consumed the echo and then verified a peer's next MLS Commit.
            let mut newer = next.clone();
            newer["stateVersion"] = json!(6);
            newer["epoch"] = json!(1);
            row.last_seq = 12;
            row.epoch = 1;
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(&key, &serde_json::to_string(&newer)?, 3)?;
            assert!(invite_response_conversation(tx, cid, &prior, &next, 11)?.is_none());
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

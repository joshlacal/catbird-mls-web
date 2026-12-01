//! Settling a refused pending group creation in the browser, mirroring the native resolver
//! (`catbird-mls/src/client/live_plane.rs` `resolve_pending_group_creation`).
//!
//! A creation is journaled before its signed `createConversation` is sent, so a lost answer
//! can be replayed byte-for-byte. A refusal is classified with the shared `chat_wire` policy
//! instead of "any non-transient 4xx deletes the journal":
//!
//! * transient (`503`, `429`, `CapacityUnavailable`, transport loss) and unclassified codes
//!   keep the bytes and back off (1 s doubling to 256 s; never past the shared 300 s ceiling) so sync never hammers;
//! * `ConversationAlreadyExists` / `IdempotencyConflict` keep the journal (the conversation
//!   may be this device's own, committed under a lost answer) and back off;
//! * `400 SignedOperationExpired` re-signs the same staged genesis with a fresh envelope once
//!   the service proves the conversation absent;
//! * a permanent refusal deletes the journal once every signed attempt has aged out and the
//!   service proves the conversation absent, and is reported as `GroupCreationRejected`.

use openmls::prelude::*;
use serde_json::{json, Value};

use catbird_mls::canonical_transport::{is_transient_wire_failure, CanonicalOperation};
use catbird_mls::client::chat_wire::{self, PendingGroupCreation};
use catbird_mls::metadata::derive_metadata_key_from_group;
use catbird_mls::storage::driver_wasm::WasmSqlBackend;
use catbird_mls::storage::{KvWriteOverlay, OpenMlsKvProvider, OpenMlsKvStorage};
use catbird_mls::MLSError;

use crate::wasm_client::{now_ms, WasmMlsClient};
use crate::wasm_client_mutations::{group_creation_key, remove_group_creation_operation};

/// `retry_code` of a journal whose expired envelope was just replaced: submit it now.
pub(crate) const GROUP_CREATION_RESIGNED: &str = "GroupCreationResigned";

/// How a refused `createConversation` is settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreationRefusal {
    /// Keep the exact bytes and back off.
    Retain,
    /// The service may already hold the conversation: keep the journal and back off.
    ExistsEvidence,
    /// The envelope aged out: re-sign once the conversation is proven absent.
    Expired,
    /// These bytes can never be accepted: abandon once the conversation is proven absent.
    Permanent,
}

pub(crate) fn classify_creation_refusal(status: u16, code: Option<&str>) -> CreationRefusal {
    if is_transient_wire_failure(status, code) {
        CreationRefusal::Retain
    } else if chat_wire::group_creation_refusal_is_expired(status, code) {
        CreationRefusal::Expired
    } else if chat_wire::group_creation_refusal_is_exists_evidence(status, code) {
        CreationRefusal::ExistsEvidence
    } else if chat_wire::group_creation_refusal_is_permanent(status, code) {
        CreationRefusal::Permanent
    } else {
        CreationRefusal::Retain
    }
}

/// Status and protocol code of a `ds_post_json` / `ds_signed_get` refusal
/// ("<METHOD> <nsid> returned HTTP <status>: <error JSON>"); `None` for any other failure.
pub(crate) fn http_refusal(error: &MLSError) -> Option<(u16, Option<String>)> {
    let MLSError::Internal(message) = error else {
        return None;
    };
    let (_, rest) = message.split_once(" returned HTTP ")?;
    let (status, body) = rest.split_once(": ")?;
    let status = status.parse::<u16>().ok()?;
    let code = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_owned));
    Some((status, code))
}

pub(crate) fn pending_group_creation_error(pending: &PendingGroupCreation) -> MLSError {
    MLSError::GroupCreationPending {
        conversation_id: pending.conversation_id.clone(),
        retry_at_ms: pending.retry_at_ms,
        last_error_code: pending
            .retry_code
            .clone()
            .unwrap_or_else(|| "GroupCreationPending".into()),
    }
}

/// Record one retained failure: bounded exponential backoff from `now_ms`.
pub(crate) fn defer_pending(pending: &mut PendingGroupCreation, code: &str, now_ms: i64) {
    pending.retry_count = pending.retry_count.saturating_add(1);
    pending.retry_at_ms = now_ms.saturating_add(chat_wire::group_creation_retry_delay_ms(
        pending.retry_count,
        None,
    ));
    pending.retry_code = Some(code.to_owned());
}

enum Presence {
    Absent,
    Exists,
}

impl WasmMlsClient {
    /// Settle one refused submission of the journal stored as `raw`. Always returns the error
    /// the caller reports: `GroupCreationPending` (retained, or re-signed with
    /// [`GROUP_CREATION_RESIGNED`]), `GroupCreationRejected` (abandoned), or a storage error.
    pub(crate) async fn settle_refused_group_creation(
        &self,
        session_token: &str,
        raw: &str,
        mut pending: PendingGroupCreation,
        verified_body: &Value,
        error: MLSError,
    ) -> MLSError {
        let refusal = http_refusal(&error);
        let class = refusal
            .as_ref()
            .map(|(status, code)| classify_creation_refusal(*status, code.as_deref()));
        let code = refusal
            .and_then(|(_, code)| code)
            .unwrap_or_else(|| "GroupCreationTransportUnavailable".into());
        let outcome = match class {
            None | Some(CreationRefusal::Retain) => self.store_deferred(raw, &mut pending, &code),
            Some(CreationRefusal::ExistsEvidence) => {
                self.store_deferred(raw, &mut pending, "ConversationExistsUnresolved")
            }
            Some(class @ (CreationRefusal::Expired | CreationRefusal::Permanent)) => {
                self.settle_final_refusal(session_token, raw, pending, verified_body, class, code)
                    .await
            }
        };
        match outcome {
            Ok(error) | Err(error) => error,
        }
    }

    async fn settle_final_refusal(
        &self,
        session_token: &str,
        raw: &str,
        mut pending: PendingGroupCreation,
        verified_body: &Value,
        class: CreationRefusal,
        code: String,
    ) -> Result<MLSError, MLSError> {
        if class == CreationRefusal::Expired {
            if let Some(last) = pending.attempts.last_mut() {
                last.expired_confirmed = true;
            }
        }
        if !chat_wire::group_creation_attempts_expired_at(&pending, now_ms())? {
            return self.store_deferred(raw, &mut pending, "CreationAttemptsMayStillCommit");
        }
        match self
            .group_creation_presence(session_token, &pending, verified_body)
            .await
        {
            Err(_) => self.store_deferred(raw, &mut pending, "CreationStateUnverified"),
            Ok(Presence::Exists) => {
                self.store_deferred(raw, &mut pending, "ConversationExistsUnresolved")
            }
            Ok(Presence::Absent) if class == CreationRefusal::Expired => {
                match self.resign_group_creation(&mut pending, verified_body) {
                    Ok(()) => {
                        self.swap_group_creation(raw, &pending)?;
                        Ok(pending_group_creation_error(&pending))
                    }
                    // The enrolled signer changed: nothing can re-sign this genesis.
                    Err(_) => self.abandon(raw, &pending, "GroupCreationSignerChanged".into()),
                }
            }
            Ok(Presence::Absent) => self.abandon(raw, &pending, code),
        }
    }

    fn store_deferred(
        &self,
        raw: &str,
        pending: &mut PendingGroupCreation,
        code: &str,
    ) -> Result<MLSError, MLSError> {
        defer_pending(pending, code, now_ms());
        self.swap_group_creation(raw, pending)?;
        Ok(pending_group_creation_error(pending))
    }

    /// Compare-and-swap the journal; a concurrent sync that already moved it wins.
    fn swap_group_creation(
        &self,
        raw: &str,
        pending: &PendingGroupCreation,
    ) -> Result<(), MLSError> {
        let key = group_creation_key(&pending.journal_id);
        let updated = serde_json::to_string(pending)?;
        self.require_db_mls()?.write_tx(|tx| {
            if tx.get_account_meta(&key)?.as_deref() == Some(raw) {
                tx.put_account_meta(&key, &updated, now_ms())?;
            }
            Ok(())
        })
    }

    fn abandon(
        &self,
        raw: &str,
        pending: &PendingGroupCreation,
        code: String,
    ) -> Result<MLSError, MLSError> {
        let key = group_creation_key(&pending.journal_id);
        self.require_db_mls()?.write_tx(|tx| {
            if tx.get_account_meta(&key)?.as_deref() == Some(raw) {
                remove_group_creation_operation(tx, &pending.journal_id)?;
            }
            Ok(())
        })?;
        tracing::warn!(
            conversation_id = %pending.conversation_id,
            %code,
            "abandoned a pending group creation the service will never accept"
        );
        Ok(MLSError::GroupCreationRejected {
            conversation_id: pending.conversation_id.clone(),
            code,
        })
    }

    /// `400 ConversationNotFound` proves absence; any readable state is presence.
    async fn group_creation_presence(
        &self,
        session_token: &str,
        pending: &PendingGroupCreation,
        verified_body: &Value,
    ) -> Result<Presence, MLSError> {
        let actor_device_id = verified_body["actorDeviceId"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("creation actorDeviceId missing".into()))?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        match self
            .ds_signed_get(
                session_token,
                actor_device_id,
                "blue.catbird.chat.getConversationState",
                &[
                    ("actorDeviceId", actor_device_id),
                    ("conversationId", pending.conversation_id.as_str()),
                ],
                &signer,
            )
            .await
        {
            Ok(_) => Ok(Presence::Exists),
            Err(error) => match http_refusal(&error) {
                Some((400, Some(code))) if code == "ConversationNotFound" => Ok(Presence::Absent),
                _ => Err(error),
            },
        }
    }

    /// Append a freshly signed attempt over the same staged genesis (native
    /// `resign_pending_group_creation`): new operation id, `signedAt` and metadata nonce.
    fn resign_group_creation(
        &self,
        pending: &mut PendingGroupCreation,
        verified_body: &Value,
    ) -> Result<(), MLSError> {
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        if signer.public() != pending.signer_public_key.as_slice() {
            return Err(MLSError::InvalidState("GroupCreationSignerChanged".into()));
        }
        let convo_uuid = uuid::Uuid::parse_str(&pending.conversation_id)
            .map_err(|_| MLSError::Cryptography("journaled conversationId is not a UUID".into()))?;
        let actor_device_id = verified_body["actorDeviceId"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("creation actorDeviceId missing".into()))?;
        let auth_generation = verified_body["authGeneration"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("creation authGeneration missing".into()))?;
        let next = chat_wire::canonicalize_wire_coordinate(&verified_body["next"], None)?;
        let generation = next["generation"]
            .as_i64()
            .ok_or_else(|| MLSError::Cryptography("creation generation missing".into()))?;
        let epoch = next["epoch"]
            .as_u64()
            .ok_or_else(|| MLSError::Cryptography("creation epoch missing".into()))?;
        let group_context_hash = chat_wire::json_bytes(&next["groupContextHash"])?;
        let confirmation_tag = chat_wire::json_bytes(&next["confirmationTag"])?;
        let snapshot = &verified_body["metadataSnapshot"];
        let metadata_version = snapshot["metadataVersion"]
            .as_u64()
            .ok_or_else(|| MLSError::Cryptography("creation metadataVersion missing".into()))?;
        let origin_seq = snapshot
            .pointer("/authorProof/originSeq")
            .and_then(Value::as_u64)
            .ok_or_else(|| MLSError::Cryptography("creation metadata originSeq missing".into()))?;

        let db = self.require_db_mls()?;
        let overlay = KvWriteOverlay::new(db.backend());
        pending
            .kv_batch
            .apply(&overlay)
            .map_err(|e| MLSError::Internal(format!("stage genesis overlay: {e:?}")))?;
        let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&pending.group_id))
            .map_err(|e| MLSError::Internal(format!("load staged genesis group: {e:?}")))?
            .ok_or_else(|| MLSError::group_not_found(&pending.conversation_id))?;
        chat_wire::require_coordinate_names_group(&next, &group, &provider)?;
        let metadata_key = derive_metadata_key_from_group(
            &mut group,
            provider.crypto(),
            provider.storage(),
            &pending.group_id,
            epoch,
        )
        .map_err(|e| MLSError::Cryptography(format!("derive staged metadata key: {e}")))?;

        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| MLSError::Internal(format!("getrandom: {e}")))?;
        let fresh_operation_id = uuid::Uuid::new_v4().to_string();
        let fresh_metadata = chat_wire::build_encrypted_metadata_snapshot_json_with_nonce(
            &metadata_key,
            &pending.group_id,
            &convo_uuid,
            generation,
            epoch,
            &group_context_hash,
            &confirmation_tag,
            &fresh_operation_id,
            metadata_version,
            origin_seq,
            &self.account_did,
            actor_device_id,
            auth_generation,
            signer.public(),
            pending.title.as_deref().unwrap_or_default(),
            pending.description.as_deref().unwrap_or_default(),
            None,
            nonce,
        )?;
        let signed_at = chat_wire::now_rfc3339_millis();
        let mut fresh_body = verified_body.clone();
        fresh_body["transitionId"] = json!(fresh_operation_id);
        fresh_body["idempotencyKey"] = json!(fresh_operation_id);
        fresh_body["signedAt"] = json!(signed_at);
        fresh_body["metadataSnapshot"] = fresh_metadata;
        if let Some(participants) = fresh_body
            .pointer_mut("/manifest/participants")
            .and_then(Value::as_array_mut)
        {
            for participant in participants {
                if let Some(id) =
                    participant.pointer_mut("/invitationProvenance/invitationTransitionId")
                {
                    *id = json!(fresh_operation_id);
                }
            }
        }
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.account_did,
            actor_device_id,
            Some(auth_generation),
            CanonicalOperation::CreateConversation,
            &fresh_body,
            &signer,
        )?;
        while pending.attempts.len() >= chat_wire::GROUP_CREATION_MAX_ATTEMPTS {
            pending.attempts.remove(1);
        }
        pending
            .attempts
            .push(chat_wire::PendingGroupCreationAttempt {
                operation_id: fresh_operation_id,
                signed_at,
                request: prepared.body.unwrap_or_default(),
                expired_confirmed: false,
            });
        pending.retry_at_ms = now_ms();
        pending.retry_count = 0;
        pending.retry_code = Some(GROUP_CREATION_RESIGNED.into());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn refusals_classify_by_shared_policy_not_by_status_class() {
        use CreationRefusal::*;
        let cases: &[(u16, Option<&str>, CreationRefusal)] = &[
            (400, Some("SignedOperationExpired"), Expired),
            (400, Some("ConversationAlreadyExists"), ExistsEvidence),
            (409, Some("ConversationAlreadyExists"), ExistsEvidence),
            (409, Some("IdempotencyConflict"), ExistsEvidence),
            (400, Some("CapacityUnavailable"), Retain),
            (503, Some("RelationshipPolicyUnavailable"), Retain),
            (429, Some("RateLimited"), Retain),
            (500, None, Retain),
            (502, None, Retain),
            (400, Some("InvalidRequest"), Permanent),
            (400, None, Permanent),
            (403, Some("RecipientBlocked"), Permanent),
            (401, Some("DeviceRevoked"), Permanent),
            (401, Some("ExpiredToken"), Retain),
            (404, Some("NotFound"), Retain),
            (413, None, Retain),
        ];
        for (status, code, want) in cases {
            assert_eq!(
                classify_creation_refusal(*status, *code),
                *want,
                "{status} {code:?}"
            );
        }
    }

    #[wasm_bindgen_test]
    fn http_refusal_reads_the_ds_error_shape_only() {
        let err = MLSError::Internal(
            r#"POST blue.catbird.chat.createConversation returned HTTP 400: {"error":"SignedOperationExpired","message":"a: b"}"#.into(),
        );
        assert_eq!(
            http_refusal(&err),
            Some((400, Some("SignedOperationExpired".into())))
        );
        let opaque = MLSError::Internal("POST x returned HTTP 502: <html>".into());
        assert_eq!(http_refusal(&opaque), Some((502, None)));
        assert_eq!(
            http_refusal(&MLSError::Internal("POST x failed: offline".into())),
            None
        );
        assert_eq!(
            http_refusal(&MLSError::Cryptography("bad answer".into())),
            None
        );
    }

    #[wasm_bindgen_test]
    fn full_key_package_inventory_is_a_no_op_not_a_failure() {
        use crate::wasm_client_mutations::is_inventory_full;
        let full = MLSError::Internal(
            r#"POST blue.catbird.chat.replenishKeyPackages returned HTTP 400: {"error":"KeyPackageInventoryLimitReached","message":"inventory full"}"#.into(),
        );
        assert!(is_inventory_full(&full));
        let other = MLSError::Internal(
            r#"POST blue.catbird.chat.replenishKeyPackages returned HTTP 400: {"error":"InvalidRequest"}"#.into(),
        );
        assert!(!is_inventory_full(&other));
        assert!(!is_inventory_full(&MLSError::Internal(
            "POST x failed: offline".into()
        )));
    }

    #[wasm_bindgen_test]
    fn retained_failures_back_off_with_a_cap() {
        let mut pending: PendingGroupCreation = serde_json::from_value(json!({
            "version": chat_wire::GROUP_CREATION_JOURNAL_VERSION,
            "conversation_id": "c", "journal_id": "j", "sequencer_did": "did:web:s",
            "group_id": [], "signer_public_key": [], "attempts": [],
            "kv_batch": catbird_mls::storage::KvWriteBatch::default(),
            "title": null, "description": null, "new_signer_json": null, "created_at_ms": 0
        }))
        .unwrap();
        let mut delays = Vec::new();
        for _ in 0..12 {
            defer_pending(&mut pending, "RelationshipPolicyUnavailable", 1_000);
            delays.push(pending.retry_at_ms - 1_000);
            assert!(pending.retry_is_deferred_at(1_000));
        }
        assert_eq!(&delays[..4], &[1_000, 2_000, 4_000, 8_000]);
        // The exponential stops doubling at 2^8 s, under the shared 300 s ceiling.
        assert_eq!(*delays.last().unwrap(), 256_000);
        assert!(delays
            .iter()
            .all(|d| *d <= chat_wire::GROUP_CREATION_MAX_RETRY_MS));
        assert!(!pending.retry_is_deferred_at(1_000 + chat_wire::GROUP_CREATION_MAX_RETRY_MS));
        assert!(matches!(
            pending_group_creation_error(&pending),
            MLSError::GroupCreationPending { ref last_error_code, .. }
                if last_error_code == "RelationshipPolicyUnavailable"
        ));
    }
}

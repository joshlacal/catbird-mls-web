//! Account deletion verification, re-anchoring, and local persistence.

#[allow(unused_imports)]
use super::*;

/// Validate the complete page before processing any entry or following its cursor.
pub(super) fn deletion_inventory_page(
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

impl WasmMlsClient {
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
        let key = crate::wasm_util::repo_signing_key(doc.atproto_key.as_ref()?)?;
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
            historical, &current, did, collection, device, &key,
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
        let (deleted_did, seq) = match self
            .verify_account_deletion_sequencer_signature(session_token, cid, sequencer_did, entry)
            .await?
        {
            Ok(verified) => verified,
            Err(reason) => {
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
            }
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
        let reason_opt =
            if !deletion_authority::sequenced_at_ms(entry).is_some_and(|sequenced_at| {
                deletion_authority::signed_before_sequenced(&write, sequenced_at)
            }) {
                Some(UnverifiedDeletionReason::SignedAfterSequenced)
            } else {
                match self
                    .resolve_account_deletion_actor_key(
                        session_token,
                        cid,
                        &deleted_did,
                        entry,
                        &write,
                    )
                    .await?
                {
                    Err(reason) => Some(reason),
                    Ok((verified_key, did_document_cache)) => {
                        self.verify_and_apply_deletion_revocation_proof(
                            session_token,
                            &DeletionRevocationCheck {
                                cid,
                                deleted_did: &deleted_did,
                                entry,
                                seq,
                                write: &write,
                                verified_key: &verified_key,
                                persist,
                            },
                            did_document_cache,
                        )
                        .await?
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

    async fn verify_account_deletion_sequencer_signature(
        &self,
        session_token: &str,
        cid: &str,
        sequencer_did: &str,
        entry: &Value,
    ) -> Result<Result<(String, i64), UnverifiedDeletionReason>, MLSError> {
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
        if let Some(verified) = current {
            return Ok(Ok(verified));
        }
        let named = entry["conversationId"].as_str().unwrap_or_default();
        let elsewhere = if !named.is_empty() && named != cid {
            if let Some(key_id) =
                chat_wire::account_deleted_entry_key_id(named, sequencer_did, entry)
            {
                let key = self
                    .fetch_sequencer_receipt_key_sec1(session_token, sequencer_did, key_id)
                    .await?;
                chat_wire::verify_account_deleted_entry_signature(named, sequencer_did, entry, &key)
                    .is_some()
            } else {
                false
            }
        } else {
            false
        };
        Ok(Err(if elsewhere {
            UnverifiedDeletionReason::OtherConversation
        } else {
            UnverifiedDeletionReason::SequencerUnverified
        }))
    }

    async fn resolve_account_deletion_actor_key(
        &self,
        session_token: &str,
        cid: &str,
        deleted_did: &str,
        entry: &Value,
        write: &DeletionActorWrite,
    ) -> Result<Result<([u8; 32], Option<Vec<u8>>), UnverifiedDeletionReason>, MLSError> {
        let mut keys = self.deletion_local_device_keys(cid, deleted_did, &write.actor_device_id);
        let mut verified_key = keys.iter().find_map(|key| {
            if deletion_authority::actor_write_signature_valid(write, key) {
                <[u8; 32]>::try_from(key.as_slice()).ok()
            } else {
                None
            }
        });
        let mut did_document_cache: Option<Vec<u8>> = None;
        if verified_key.is_none() {
            if let Some(proof) = deletion_authority::key_proof_bytes(entry) {
                if let Some(document) = self
                    .resolve_did_document(session_token, deleted_did)
                    .await?
                {
                    let verify_key = |proof: &[u8]| {
                        deletion_authority::device_key_from_key_proof(
                            proof,
                            deleted_did,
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
                                deleted_did,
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
                        if deletion_authority::actor_write_signature_valid(write, &key) {
                            verified_key = <[u8; 32]>::try_from(key.as_slice()).ok();
                        }
                        keys.push(key);
                    }
                    did_document_cache = Some(document);
                }
            }
        }
        match verified_key {
            Some(key) => Ok(Ok((key, did_document_cache))),
            None => Ok(Err(if keys.is_empty() {
                UnverifiedDeletionReason::DeviceKeyUnavailable
            } else {
                UnverifiedDeletionReason::BadSignature
            })),
        }
    }

    async fn verify_and_apply_deletion_revocation_proof(
        &self,
        session_token: &str,
        check: &DeletionRevocationCheck<'_>,
        did_document_cache: Option<Vec<u8>>,
    ) -> Result<Option<UnverifiedDeletionReason>, MLSError> {
        let db = self.require_db_mls()?;
        let revoked_at = db
            .backend()
            .get_account_meta(&deletion_authority::verified_device_revocation_key(
                check.deleted_did,
                &check.write.actor_device_id,
            ))?
            .and_then(|raw| raw.parse::<i64>().ok());
        let self_op = db.backend().get_account_meta(
            &deletion_authority::verified_device_revocation_self_op_key(
                check.deleted_did,
                &check.write.actor_device_id,
            ),
        )?;
        if self_op.as_deref() != Some(check.write.operation_id.as_str())
            && deletion_authority::revoked_at_signed_instant(revoked_at, check.write.signed_at_ms)
        {
            return Ok(Some(UnverifiedDeletionReason::DeviceRevokedAtSignedAt));
        }
        let applied_op = db
            .backend()
            .get_labyrinth_state(&deletion_authority::deletion_operation_key(
                check.cid,
                check.deleted_did,
                &check.write.operation_id,
            ))?
            .as_deref()
            .and_then(|raw| std::str::from_utf8(raw).ok()?.parse::<i64>().ok());
        if applied_op.is_some_and(|prior_seq| prior_seq != check.seq) {
            return Ok(Some(UnverifiedDeletionReason::Replayed));
        }
        let marker = db
            .backend()
            .get_labyrinth_state(&chat_wire::account_deletion_key(
                check.cid,
                check.deleted_did,
            ))?
            .as_deref()
            .and_then(AppliedAccountDeletion::decode);
        if marker
            .as_ref()
            .and_then(|m| m.operation(&check.write.operation_id))
            .is_some_and(|op| {
                op.seq == check.seq
                    && op.signed_at_ms == check.write.signed_at_ms
                    && op.actor_device_id.as_deref() == Some(check.write.actor_device_id.as_str())
            })
        {
            return Ok(None);
        }
        let rev_proof = match deletion_authority::revocation_proof_bytes(check.entry) {
            Ok(None) => return Ok(Some(UnverifiedDeletionReason::RevocationStatusUnproven)),
            Err(reason) => return Ok(Some(reason)),
            Ok(Some(rev_proof)) => rev_proof,
        };
        let doc_opt = match did_document_cache {
            Some(doc) => Some(doc),
            None => {
                self.resolve_did_document(session_token, check.deleted_did)
                    .await?
            }
        };
        let Some(doc) = doc_opt else {
            return Ok(Some(UnverifiedDeletionReason::RevocationStatusUnproven));
        };
        let verify = |proof: &[u8]| {
            deletion_authority::verify_self_deletion_revocation_proof(
                proof,
                check.deleted_did,
                check.write,
                check.verified_key,
                &doc,
            )
        };
        let mut result = verify(&rev_proof);
        if result.is_err() {
            if let Some(current) = self
                .reanchor_deletion_record(
                    &rev_proof,
                    check.deleted_did,
                    deletion_authority::DEVICE_REVOCATION_COLLECTION,
                    &check.write.actor_device_id,
                    &doc,
                )
                .await
            {
                result = verify(&current);
            }
        }
        match result {
            Ok(()) => {
                if !check.persist {
                    return Ok(None);
                }
                let applied = AppliedAccountDeletion {
                    seq: check.seq,
                    signed_at_ms: check.write.signed_at_ms,
                    operation_id: check.write.operation_id.clone(),
                    actor_device_id: Some(check.write.actor_device_id.clone()),
                };
                let applied_ok = self.apply_verified_account_deletion(
                    check.cid,
                    check.deleted_did,
                    &applied,
                    now_ms(),
                )?;
                if applied_ok {
                    Ok(None)
                } else {
                    Ok(Some(UnverifiedDeletionReason::Replayed))
                }
            }
            Err(reason) => Ok(Some(reason)),
        }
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
}

struct DeletionRevocationCheck<'a> {
    cid: &'a str,
    deleted_did: &'a str,
    entry: &'a Value,
    seq: i64,
    write: &'a DeletionActorWrite,
    verified_key: &'a [u8; 32],
    persist: bool,
}

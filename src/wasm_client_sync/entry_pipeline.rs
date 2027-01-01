//! Conversation entry fetching, batch/sequential decryption, and application verification.

#[allow(unused_imports)]
use super::control_dispatch::{ControlDispatchOutcome, ControlEntryContext};
use super::*;

fn is_application_entry(entry_type: &str, body_type: &str, body: &Value, entry: &Value) -> bool {
    entry_type.ends_with("applicationMessageEntry")
        || entry_type.ends_with("applicationEntry")
        || body_type.ends_with("applicationSendBody")
        || body.get("applicationMessage").is_some()
        || entry.get("applicationMessage").is_some()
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

/// Peer send-counter metadata recorded alongside an application entry or gap.
pub(super) struct PeerSendCounterEntry<'a> {
    pub cid: &'a str,
    pub generation: i64,
    pub epoch: i64,
    pub seq: i64,
    pub sender_did: &'a str,
    pub sender_device_id: &'a str,
    pub send_counter: Option<u64>,
    pub recorded_at_ms: i64,
}

pub(super) fn record_wasm_peer_send_counter(
    tx: &(impl WasmSqlBackend + ?Sized),
    entry: &PeerSendCounterEntry<'_>,
) -> Result<(), MLSError> {
    let PeerSendCounterEntry {
        cid,
        generation,
        epoch,
        seq,
        sender_did,
        sender_device_id,
        send_counter,
        recorded_at_ms,
    } = *entry;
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
pub(super) type VerifiedLeafMap = std::collections::HashMap<Vec<u8>, (String, String, Vec<u8>)>;

pub(super) struct ApplicationEntryInput<'a> {
    pub(super) entry_seq: i64,
    pub(super) msg_id: &'a str,
    pub(super) expected_rcpt_entry_id: &'a str,
    pub(super) verified_body: &'a Value,
    pub(super) rcpt_val: &'a Value,
    pub(super) rcpt_key: &'a [u8],
    pub(super) ct_bytes: &'a [u8],
    pub(super) peer_counter: Option<&'a (i64, i64, String, String, u64)>,
    pub(super) ts: i64,
}

pub(super) struct ApplicationVerificationLookup<'a> {
    pub(super) cid: &'a str,
    pub(super) account_did: &'a str,
    pub(super) peer_map: &'a BTreeMap<String, Vec<(String, Vec<u8>)>>,
    pub(super) group_id_hex: &'a str,
    pub(super) expected_member_dids: Option<&'a [String]>,
    pub(super) verified_leaves: Option<&'a mut VerifiedLeafMap>,
}

/// Shared cryptographic verification and persistence pipeline for an unpruned
/// application entry. Leaves `tx.upsert_conversation(convo)` to the caller so
/// the batched fast path can coalesce conversation row flushes while the
/// single-entry fallback upserts once per transaction.
pub(super) fn verify_and_persist_application_entry<K: catbird_mls::storage::KvBackend>(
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
                &PeerSendCounterEntry {
                    cid: lookup.cid,
                    generation: *generation,
                    epoch: *epoch,
                    seq: entry.entry_seq,
                    sender_did,
                    sender_device_id,
                    send_counter: Some(*send_counter),
                    recorded_at_ms: entry.ts,
                },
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

/// Preserve an authenticated, schema-valid structured `MLSMessagePayload::reaction`, `edit`, or
/// `tombstone` frame on the receive path when pinned
/// `catbird-mls::messaging::receive::parse_canonical_message_body` wraps JSON without top-level
/// `text`/`content` as `{"text": ...}`. Normal text (including JSON-looking text) remains wrapped
/// as text.
pub(super) fn received_plaintext_json(labyrinth_frame_json: &str, parsed_json: String) -> String {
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
    if crate::interaction_wire::is_structured_mutation_frame(labyrinth_frame_json) {
        return labyrinth_frame_json.to_string();
    }
    parsed_json
}

use super::commits::ApplicationPriorCheck;

impl WasmMlsClient {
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

    pub(super) async fn read_room_entries_locked(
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

    pub(super) async fn apply_fetched_entries(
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
        let expected_next_seq = convo
            .last_seq
            .max(0)
            .checked_add(1)
            .ok_or_else(|| MLSError::Cryptography("conversation sequence exhausted".into()))?;
        let _ = self.require_db_mls()?;

        // Phase 1: DID pre-warming
        let EntryDidPrewarm {
            mut peer_map,
            mut cached_dids,
            channel,
        } = self
            .prewarm_entry_dids(session_token, convo, &sorted_entries)
            .await?;

        let session = SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            auth_gen: 0,
        };
        let sync_pass = SyncPass {
            session_token,
            canonical_dev_id,
            signer,
            cid,
            batch: &sorted_entries,
        };
        let mut receipt_key_cache: std::collections::HashMap<String, Vec<u8>> =
            std::collections::HashMap::new();
        let mut state = EntryLoopState {
            entry_idx: 0,
            expected_next_seq,
            pass,
            channel,
        };

        while state.entry_idx < sorted_entries.len() {
            // Phase 2: 64-entry batch application decryption with SQLite SAVEPOINTs
            if self
                .try_decrypt_application_batch(
                    &session,
                    convo,
                    &sorted_entries,
                    &peer_map,
                    &mut receipt_key_cache,
                    &mut state,
                )
                .await?
            {
                continue;
            }

            // Phase 3: Sequence and account deletion checks
            let entry = &sorted_entries[state.entry_idx];
            state.entry_idx += 1;
            let Some(parsed) = self
                .check_entry_sequence_and_deletion(session_token, convo, entry, &mut state)
                .await?
            else {
                continue;
            };

            // Phase 4: Direct request acceptance
            if parsed.entry_type.ends_with("directRequestAcceptanceEntry")
                || parsed.body_type.ends_with("directRequestAcceptanceBody")
            {
                self.process_direct_request_acceptance_entry(
                    &session, cid, &parsed, &peer_map, state.pass,
                )
                .await?;
                continue;
            }

            // Phase 5: Sequential application decryption
            if parsed.is_application {
                self.decrypt_application_entry_sequential(
                    &session,
                    convo,
                    &parsed,
                    &mut peer_map,
                    &mut cached_dids,
                    &state.channel,
                    state.pass,
                )
                .await?;
                continue;
            }

            // Phase 6: Signed control entry dispatch
            let ctrl_ctx = ControlEntryContext {
                session: &session,
                sync_pass: &sync_pass,
                convo,
                entry: parsed.entry,
                signed_req: parsed.signed_req,
                entry_seq: parsed.entry_seq,
                ts: parsed.ts,
            };
            if matches!(
                self.dispatch_signed_control_entry(&ctrl_ctx, &mut peer_map, state.pass)
                    .await?,
                ControlDispatchOutcome::BreakPass
            ) {
                break;
            }
        }
        Ok(())
    }

    /// Phase 1: pre-warm peer device keys for all DIDs referenced in the fetched batch.
    async fn prewarm_entry_dids(
        &self,
        session_token: &str,
        convo: &ConversationRow,
        sorted_entries: &[Value],
    ) -> Result<EntryDidPrewarm, MLSError> {
        let is_channel = self
            .require_db_mls()?
            .backend()
            .get_account_meta(&crate::security_policy::conversation_kind_key(
                &convo.conversation_id,
            ))?
            .as_deref()
            == Some("channel");
        let mut candidate_dids = BTreeMap::new();
        let mut deleting_dids = BTreeSet::new();
        for entry in sorted_entries {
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
            !is_application_entry(et, bt, bd, entry)
        });
        if has_non_application && !is_channel {
            if let Ok(roster) = self.cached_epoch_roster(&convo.group_id, convo.epoch) {
                for d in roster.member_dids {
                    candidate_dids.insert(d, ());
                }
            }
        }
        let mut claimed_app_devices: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if !has_non_application {
            for entry in sorted_entries {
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
        let mut cached_dids: BTreeSet<String> = BTreeSet::new();
        let mut dids_to_fetch: Vec<String> = Vec::new();
        {
            let cache = self.pds_device_key_cache.borrow();
            for did in candidate_dids.keys() {
                if !has_non_application && !deleting_dids.contains(did) {
                    let cached_hit = cache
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
                        cached_dids.insert(did.clone());
                        continue;
                    }
                }
                dids_to_fetch.push(did.clone());
            }
        }
        let deleting_dids_ref = &deleting_dids;
        let claimed_app_devices_ref = &claimed_app_devices;
        let mut fetch_stream = stream::iter(dids_to_fetch)
            .map(|did| async move {
                let is_deleting = deleting_dids_ref.contains(&did);
                let allow_coalesced_cache = !has_non_application && !is_deleting;
                let fetched = self
                    .fetch_peer_device_keys_via_pds_with_options(
                        session_token,
                        &did,
                        false,
                        allow_coalesced_cache,
                        false,
                    )
                    .await;
                let fetched = match fetched {
                    Ok(pairs)
                        if allow_coalesced_cache
                            && claimed_app_devices_ref.get(&did).is_some_and(|devs| {
                                !devs
                                    .iter()
                                    .all(|req_dev| pairs.iter().any(|(d, _)| d == req_dev))
                            }) =>
                    {
                        self.fetch_peer_device_keys_via_pds_fresh(session_token, &did, false)
                            .await
                    }
                    other => other,
                };
                match fetched {
                    Ok(pairs) => Ok((did, pairs, None)),
                    Err(error) if is_deleting => {
                        tracing::warn!(%did, %error, "deleted account PDS keys unavailable; retaining deletion evidence");
                        Ok((did, Vec::new(), None))
                    }
                    // `O12`: one sender's failed device proof quarantines that sender's channel
                    // messages; it never stops the channel for everyone else.
                    Err(
                        MLSError::InsufficientPermissions { operation: reason }
                        | MLSError::Cryptography(reason),
                    ) if is_channel => Ok((did, Vec::new(), Some(reason))),
                    Err(error) => Err(error),
                }
            })
            .buffer_unordered(MAX_CONCURRENT_PEER_VERIFICATIONS);
        let mut pds_failures = BTreeMap::new();
        while let Some(res) = fetch_stream.next().await {
            let (did, pairs, failure) = res?;
            if let Some(reason) = failure {
                pds_failures.insert(did.clone(), reason);
            }
            peer_map.insert(did, pairs);
        }
        drop(fetch_stream);
        Ok(EntryDidPrewarm {
            peer_map,
            cached_dids,
            channel: ChannelEntryPass {
                is_channel,
                pds_failures,
                deleting_dids,
            },
        })
    }

    /// Collect up to 64 contiguous normal unpruned `applicationEntry` items for the batch fast-path.
    async fn collect_application_batch<'a>(
        &self,
        session: &SyncSessionContext<'_>,
        convo: &ConversationRow,
        sorted_entries: &'a [Value],
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
        receipt_key_cache: &mut std::collections::HashMap<String, Vec<u8>>,
        state: &EntryLoopState<'_>,
    ) -> Result<Vec<PreparedBatchAppEntry<'a>>, MLSError> {
        const MAX_APP_BATCH: usize = 64;
        let cid = convo.conversation_id.as_str();
        let db = self.require_db_mls()?;
        let mut app_batch: Vec<PreparedBatchAppEntry<'a>> = Vec::new();
        let cached_local_coords = self.local_coordinates(cid).ok().flatten();
        let parsed_local_coords = cached_local_coords.as_ref().and_then(|local| {
            let epoch = local["epoch"].as_i64()?;
            let gen = local["generation"].as_i64()?;
            let gch = chat_wire::json_bytes(&local["groupContextHash"]).ok()?;
            let ctag = chat_wire::json_bytes(&local["confirmationTag"]).ok()?;
            Some((epoch, gen, gch, ctag))
        });
        if cached_local_coords.is_some() && parsed_local_coords.is_none() {
            return Ok(app_batch);
        }

        let mut look_idx = state.entry_idx;
        let mut look_expected_seq = state.expected_next_seq;
        while look_idx < sorted_entries.len() && app_batch.len() < MAX_APP_BATCH {
            let cand = &sorted_entries[look_idx];
            let Some(cand_seq) = cand.get("seq").and_then(Value::as_i64).filter(|s| *s >= 1) else {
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
            let cand_is_app = is_application_entry(cand_type, cand_body_type, cand_raw_body, cand);
            if !cand_is_app || cand.get("payloadPruned").and_then(Value::as_bool) == Some(true) {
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
            if state.channel.is_channel {
                if let (Some(actor_did), Some(actor_dev)) = (
                    cand_raw_body.get("actorDid").and_then(Value::as_str),
                    cand_raw_body.get("actorDeviceId").and_then(Value::as_str),
                ) {
                    if state.channel.pds_failures.contains_key(actor_did)
                        || channel_d1_state(db.backend(), cid)?
                            .is_leaf_failed(actor_did, actor_dev)
                            .is_some()
                    {
                        break;
                    }
                }
            }
            let Ok(verified_body) =
                verify_application_body(cand_signed, cand, peer_map, cid, cand_msg_id)
            else {
                break;
            };
            let Some(rcpt_val) = cand.get("sequencerReceipt").filter(|v| v.is_object()) else {
                break;
            };
            if let Some((local_epoch, local_gen, ref local_gch, ref local_ctag)) =
                parsed_local_coords
            {
                let Ok(prior) =
                    chat_wire::canonicalize_wire_coordinate(&verified_body["prior"], Some(cid))
                else {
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
                    let Ok(prior_gch) = chat_wire::json_bytes(&prior["groupContextHash"]) else {
                        break;
                    };
                    let Ok(prior_ctag) = chat_wire::json_bytes(&prior["confirmationTag"]) else {
                        break;
                    };
                    if &prior_gch != local_gch || &prior_ctag != local_ctag {
                        break;
                    }
                }
            }
            let Ok(kid) = chat_wire::sequencer_receipt_kid(&convo.sequencer_did, rcpt_val) else {
                break;
            };
            let rcpt_cache_key = format!("{}|{kid}", convo.sequencer_did);
            let rcpt_key = if let Some(cached_k) = receipt_key_cache.get(&rcpt_cache_key) {
                cached_k.clone()
            } else {
                let Ok(fetched_k) = self
                    .fetch_sequencer_receipt_key_sec1(
                        session.session_token,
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
            let journal_key = crate::wasm_client_mutations::pending_send_key(cid, cand_msg_id);
            if db.backend().get_account_meta(&journal_key)?.is_some() {
                break;
            }
            let peer_counter = {
                let sender_did = verified_body["actorDid"].as_str().unwrap_or_default();
                let sender_device_id = verified_body["actorDeviceId"].as_str().unwrap_or_default();
                if sender_did == self.account_did && sender_device_id == session.canonical_dev_id {
                    None
                } else {
                    let Some(send_counter) = verified_body["sendCounter"].as_u64() else {
                        break;
                    };
                    let Some(generation) = verified_body["prior"]["generation"].as_i64() else {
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
            let Some(bytes_val) = app_obj.get("bytes").or_else(|| cand.get("ciphertext")) else {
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
        Ok(app_batch)
    }

    /// Phase 2: coalesce up to 64 contiguous application entries into one `write_tx` + one
    /// `MlsGroup::load` with per-message SQLite `SAVEPOINT app_msg` isolation so any error or
    /// permanent undecryptable gap rolls back only that message while committing the valid prefix.
    async fn try_decrypt_application_batch(
        &self,
        session: &SyncSessionContext<'_>,
        convo: &ConversationRow,
        sorted_entries: &[Value],
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
        receipt_key_cache: &mut std::collections::HashMap<String, Vec<u8>>,
        state: &mut EntryLoopState<'_>,
    ) -> Result<bool, MLSError> {
        let app_batch = self
            .collect_application_batch(
                session,
                convo,
                sorted_entries,
                peer_map,
                receipt_key_cache,
                state,
            )
            .await?;
        if app_batch.is_empty() {
            return Ok(false);
        }

        type BatchStopError = (usize, MLSError, Option<(&'static str, i64)>);
        let cid = convo.conversation_id.as_str();
        let db = self.require_db_mls()?;
        let conn_ref = db.backend();
        let (applied_in_tx, stopped): (usize, Option<BatchStopError>) = db.write_tx(|tx| {
            let mut c = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let group_id_hex = hex::encode(&c.group_id);
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let expected_member_dids = crate::wasm_client_mutations::member_root_dids(&group)?;
            let mut verified_leaves: std::collections::HashMap<Vec<u8>, (String, String, Vec<u8>)> =
                std::collections::HashMap::new();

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
                    if let Err(err) =
                        chat_wire::verify_next_peer_send_counter(last.as_deref(), send_counter)
                    {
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
                    peer_map,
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
                        return Ok((applied_count, Some((batch_i, err, undecryptable))));
                    }
                }
            }
            if convo_dirty {
                tx.upsert_conversation(&c)?;
            }
            Ok((applied_count, None))
        })?;

        if applied_in_tx > 0 {
            state.entry_idx += applied_in_tx;
            state.expected_next_seq = state
                .expected_next_seq
                .checked_add(applied_in_tx as i64)
                .ok_or_else(|| MLSError::Cryptography("conversation sequence exhausted".into()))?;
            state.pass.applied = state.pass.applied.saturating_add(applied_in_tx as u32);
            state.pass.max_seq = state
                .pass
                .max_seq
                .max(app_batch[applied_in_tx - 1].entry_seq);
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
                    peer_map,
                )?;
                state.entry_idx += 1;
                state.expected_next_seq =
                    state.expected_next_seq.checked_add(1).ok_or_else(|| {
                        MLSError::Cryptography("conversation sequence exhausted".into())
                    })?;
                state.pass.max_seq = state.pass.max_seq.max(failed.entry_seq);
                state.pass.applied = state.pass.applied.saturating_add(1);
                return Ok(true);
            }
            return Err(error);
        }
        Ok(true)
    }

    /// Phase 3: validate sequence contiguity, skip replayed control entries, and process
    /// `ACCOUNT_DELETED_ENTRY_KIND` entries before dispatching further phases.
    async fn check_entry_sequence_and_deletion<'a>(
        &self,
        session_token: &str,
        convo: &ConversationRow,
        entry: &'a Value,
        state: &mut EntryLoopState<'_>,
    ) -> Result<Option<ParsedPipelineEntry<'a>>, MLSError> {
        let cid = convo.conversation_id.as_str();
        let entry_seq = entry
            .get("seq")
            .and_then(|v| v.as_i64())
            .filter(|seq| *seq >= 1)
            .ok_or_else(|| {
                MLSError::Cryptography("conversation entry missing a positive seq".into())
            })?;
        if entry_seq != state.expected_next_seq {
            return Err(MLSError::Cryptography(format!(
                "non-contiguous conversation sequence: expected {}, received {entry_seq}",
                state.expected_next_seq
            )));
        }
        state.expected_next_seq = state
            .expected_next_seq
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
        let is_application = is_application_entry(entry_type, body_type, body, entry);
        if entry_seq <= convo.last_seq && !is_application {
            // A replayed control entry must not reapply its effects.
            return Ok(None);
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
            state.pass.applied = state.pass.applied.saturating_add(1);
            state.pass.max_seq = state.pass.max_seq.max(entry_seq);
            return Ok(None);
        }

        Ok(Some(ParsedPipelineEntry {
            entry,
            entry_seq,
            entry_type,
            signed_req,
            body,
            body_type,
            ts,
            is_application,
        }))
    }

    /// Phase 4: verify and apply a `directRequestAcceptanceEntry` / `directRequestAcceptanceBody`.
    async fn process_direct_request_acceptance_entry(
        &self,
        session: &SyncSessionContext<'_>,
        cid: &str,
        parsed: &ParsedPipelineEntry<'_>,
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
        pass: &mut EntryPass,
    ) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        // Contract A: verified before any effect; a failure changes nothing.
        let next = self
            .verify_synced_direct_request_acceptance(
                session,
                cid,
                parsed.entry,
                parsed.entry_seq,
                peer_map,
            )
            .await?;
        let next = serde_json::to_string(&next)?;
        db.write_tx(|tx| {
            let mut reqs = tx.list_requests(None)?;
            for r in &mut reqs {
                if r.conversation_id == cid {
                    r.consent = "accepted".to_string();
                    r.updated_at_ms = parsed.ts;
                    tx.upsert_request(r)?;
                }
            }
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next, parsed.ts)?;
            if let Some(did) = parsed.body["actorDid"].as_str() {
                tx.put_account_meta(
                    &chat_wire::verified_participant_admission_key(cid, did),
                    "true",
                    parsed.ts,
                )?;
                if let (Some(dev_id), Some(key_id)) = (
                    parsed.body["actorDeviceId"].as_str(),
                    parsed.body["keyId"].as_str(),
                ) {
                    tx.put_account_meta(
                        &chat_wire::verified_admitted_device_key(cid, did),
                        &format!("{dev_id}|{key_id}"),
                        parsed.ts,
                    )?;
                }
                if let Some(mut roster) = stored_roster(tx, cid)? {
                    if let Some(obj) = roster.as_object_mut() {
                        obj.insert(
                            did.to_owned(),
                            json!({ "role": "admin", "status": "active" }),
                        );
                    }
                    store_roster(tx, cid, &roster, parsed.ts)?;
                }
            }
            if let Some(mut c) = tx.get_conversation(cid)? {
                c.last_seq = c.last_seq.max(parsed.entry_seq);
                c.updated_at_ms = parsed.ts;
                tx.upsert_conversation(&c)?;
            }
            Ok(())
        })?;
        pass.saw_c33_accept = true;
        pass.max_seq = pass.max_seq.max(parsed.entry_seq);
        pass.applied = pass.applied.saturating_add(1);
        Ok(())
    }

    /// Phase 5: sequential application entry decryption (pruned receipts, send journal recovery,
    /// archive evidence finalization, and single-entry decrypt/undecryptable gap handling).
    #[allow(clippy::too_many_arguments)]
    async fn decrypt_application_entry_sequential(
        &self,
        session: &SyncSessionContext<'_>,
        convo: &ConversationRow,
        parsed: &ParsedPipelineEntry<'_>,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
        cached_dids: &mut BTreeSet<String>,
        channel: &ChannelEntryPass,
        pass: &mut EntryPass,
    ) -> Result<(), MLSError> {
        let cid = convo.conversation_id.as_str();
        let db = self.require_db_mls()?;
        let is_pruned = parsed.entry.get("payloadPruned").and_then(Value::as_bool) == Some(true);
        let msg_id = parsed
            .body
            .get("messageId")
            .or_else(|| parsed.entry.get("messageId"))
            .or_else(|| parsed.entry.get("entryId"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if msg_id.is_empty() {
            return Err(MLSError::Cryptography(format!(
                "application entry at seq {} has no message id",
                parsed.entry_seq
            )));
        }
        if channel.is_channel
            && !is_pruned
            && self
                .quarantine_channel_entry_if_unproved(
                    session,
                    convo,
                    parsed,
                    msg_id,
                    peer_map,
                    cached_dids,
                    channel,
                )
                .await?
        {
            pass.max_seq = pass.max_seq.max(parsed.entry_seq);
            return Ok(());
        }
        let verified_body = if is_pruned {
            None
        } else {
            match verify_application_body(parsed.signed_req, parsed.entry, peer_map, cid, msg_id) {
                Ok(verified) => Some(verified),
                Err(err) => {
                    let actor_did = parsed
                        .signed_req
                        .pointer("/body/actorDid")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if !actor_did.is_empty() && cached_dids.remove(actor_did) {
                        let fresh_pairs = self
                            .fetch_peer_device_keys_via_pds_fresh(
                                session.session_token,
                                actor_did,
                                false,
                            )
                            .await?;
                        peer_map.insert(actor_did.to_owned(), fresh_pairs);
                        Some(verify_application_body(
                            parsed.signed_req,
                            parsed.entry,
                            peer_map,
                            cid,
                            msg_id,
                        )?)
                    } else {
                        return Err(err);
                    }
                }
            }
        };
        let body = verified_body.as_ref().unwrap_or(parsed.body);
        let rcpt_val = parsed
            .entry
            .get("sequencerReceipt")
            .filter(|v| v.is_object())
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "I13: applicationEntry {msg_id} at seq {} missing sequencerReceipt",
                    parsed.entry_seq
                ))
            })?;
        let expected_rcpt_entry_id = parsed
            .entry
            .get("entryId")
            .and_then(|v| v.as_str())
            .unwrap_or(msg_id);
        if !is_pruned {
            self.verify_application_prior_or_flag_fork(
                session,
                &ApplicationPriorCheck {
                    cid,
                    entry_seq: parsed.entry_seq,
                    entry_id: expected_rcpt_entry_id,
                    body,
                    receipt: rcpt_val,
                    peer_map,
                },
            )
            .await?;
        }
        let rcpt_key = self
            .receipt_key_for(session.session_token, &convo.sequencer_did, rcpt_val)
            .await?;
        let rcpt_sec1 = rcpt_key.as_slice();
        let evidence_key = format!("native.message:{cid}:{msg_id}");
        if db.backend().get_message(msg_id)?.is_some()
            && db.backend().get_labyrinth_state(&evidence_key)?.is_some()
        {
            self.finish_received_archive_evidence(
                cid,
                msg_id,
                parsed.entry_seq,
                expected_rcpt_entry_id,
                rcpt_val,
                rcpt_sec1,
            )?;
            pass.max_seq = pass.max_seq.max(parsed.entry_seq);
            pass.applied = pass.applied.saturating_add(1);
            return Ok(());
        }
        if is_pruned {
            self.apply_pruned_application_entry(
                cid,
                session.canonical_dev_id,
                parsed,
                expected_rcpt_entry_id,
                rcpt_val,
                rcpt_sec1,
            )?;
            pass.max_seq = pass.max_seq.max(parsed.entry_seq);
            pass.applied = pass.applied.saturating_add(1);
            return Ok(());
        }
        let peer_counter =
            self.resolve_application_peer_counter(cid, session.canonical_dev_id, body)?;
        let app_obj = body
            .get("applicationMessage")
            .or_else(|| parsed.entry.get("applicationMessage"))
            .unwrap_or(parsed.entry);
        let ct_bytes = chat_wire::json_bytes(
            app_obj
                .get("bytes")
                .or_else(|| parsed.entry.get("ciphertext"))
                .ok_or_else(|| MLSError::invalid_input("applicationMessageEntry missing bytes"))?,
        )?;
        let journal_key = crate::wasm_client_mutations::pending_send_key(cid, msg_id);
        if let Some(raw) = db.backend().get_account_meta(&journal_key)? {
            let pending: crate::wasm_client_mutations::PendingApplicationSend =
                serde_json::from_str(&raw)
                    .map_err(|e| MLSError::Internal(format!("parse send journal: {e}")))?;
            if pending.archive.sender_did != self.account_did
                || pending.archive.sender_device_id != session.canonical_dev_id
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
            self.finish_application_send(
                pending,
                rcpt_val,
                expected_rcpt_entry_id,
                rcpt_sec1,
                Some(parsed.entry_seq),
                None,
            )?;
            pass.max_seq = pass.max_seq.max(parsed.entry_seq);
            pass.applied = pass.applied.saturating_add(1);
            return Ok(());
        }

        let entry_input = ApplicationEntryInput {
            entry_seq: parsed.entry_seq,
            msg_id,
            expected_rcpt_entry_id,
            verified_body: body,
            rcpt_val,
            rcpt_key: rcpt_sec1,
            ct_bytes: ct_bytes.as_slice(),
            peer_counter: peer_counter.as_ref(),
            ts: parsed.ts,
        };
        let mut undecryptable = None;
        let decrypt_result = db.write_tx(|tx| {
            let mut c = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let group_id_hex = hex::encode(&c.group_id);
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&c.group_id))
                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let mut lookup = ApplicationVerificationLookup {
                cid,
                account_did: &self.account_did,
                peer_map,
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
            self.record_undecryptable_application_gap(
                cid,
                &entry_input,
                reason,
                epoch,
                error,
                peer_map,
            )?;
            pass.max_seq = pass.max_seq.max(parsed.entry_seq);
            pass.applied = pass.applied.saturating_add(1);
            return Ok(());
        }
        decrypt_result?;
        pass.max_seq = pass.max_seq.max(parsed.entry_seq);
        pass.applied = pass.applied.saturating_add(1);
        Ok(())
    }

    /// Scheduled `D-1` JIT receive check (`Spec §6.4 #4`, `O12`): on `channel`, quarantine an
    /// unpruned inbound application message whose sender failed PDS proof authoritatively, is
    /// absent from its proved PDS device directory, or conflicts with its MLS leaf signature key.
    /// Its `I13` receipt verifies and the cursor advances, but nothing is attributed or inserted
    /// into `messages`. Keys served from the cache are read again before they can quarantine
    /// anything, and a leaf that failed `D-1` before is cleared once its key proves. Returns
    /// whether the entry was quarantined.
    #[allow(clippy::too_many_arguments)]
    async fn quarantine_channel_entry_if_unproved(
        &self,
        session: &SyncSessionContext<'_>,
        convo: &ConversationRow,
        parsed: &ParsedPipelineEntry<'_>,
        msg_id: &str,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
        cached_dids: &mut BTreeSet<String>,
        channel: &ChannelEntryPass,
    ) -> Result<bool, MLSError> {
        use catbird_mls::client::channel_scaling;
        let cid = convo.conversation_id.as_str();
        let db = self.require_db_mls()?;
        let claimed_did = parsed.body["actorDid"].as_str().unwrap_or_default();
        let claimed_dev = parsed.body["actorDeviceId"].as_str().unwrap_or_default();
        if claimed_did.is_empty()
            || claimed_dev.is_empty()
            || channel.deleting_dids.contains(claimed_did)
        {
            return Ok(false);
        }
        let leaf_key: Option<Vec<u8>> = self
            .cached_epoch_roster(&convo.group_id, convo.epoch)
            .ok()
            .and_then(|roster| {
                roster
                    .leaves_with_keys
                    .into_iter()
                    .find_map(|(did, dev, sig)| {
                        (did == claimed_did && dev == claimed_dev).then(|| sig.to_vec())
                    })
            });
        let directory_failure = |peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>| {
            match peer_map
                .get(claimed_did)
                .and_then(|devs| devs.iter().find(|(dev, _)| dev == claimed_dev))
            {
                None => Some(format!(
                    "O12: sender {claimed_did}#{claimed_dev} absent from proved PDS device directory"
                )),
                Some((_, pds_key)) => leaf_key.as_ref().filter(|leaf| *leaf != pds_key).map(|_| {
                    format!(
                        "O12: sender {claimed_did}#{claimed_dev} MLS leaf key conflicts with PDS device key"
                    )
                }),
            }
        };
        let failure = match channel.pds_failures.get(claimed_did) {
            Some(reason) => Some(format!(
                "O12: sender {claimed_did}#{claimed_dev} PDS device proof failed: {reason}"
            )),
            None => {
                let mut failure = directory_failure(peer_map);
                if failure.is_some() && cached_dids.remove(claimed_did) {
                    let fresh = self
                        .fetch_peer_device_keys_via_pds_fresh(
                            session.session_token,
                            claimed_did,
                            false,
                        )
                        .await?;
                    peer_map.insert(claimed_did.to_owned(), fresh);
                    failure = directory_failure(peer_map);
                }
                failure
            }
        };
        let Some(reason) = failure else {
            // The directory now proves the key, so an earlier failed proof no longer holds.
            let mut d1_state = channel_d1_state(db.backend(), cid)?;
            if d1_state.is_leaf_failed(claimed_did, claimed_dev).is_some() {
                let pds_key = peer_map
                    .get(claimed_did)
                    .and_then(|devs| devs.iter().find(|(dev, _)| dev == claimed_dev))
                    .map(|(_, key)| key.as_slice())
                    .unwrap_or_default();
                d1_state.upsert_leaf(
                    claimed_did,
                    claimed_dev,
                    pds_key,
                    channel_scaling::ChannelD1LeafStatus::Verified,
                    parsed.ts,
                );
                let encoded = serde_json::to_string(&d1_state)?;
                db.write_tx(|tx| {
                    tx.put_account_meta(
                        &channel_scaling::channel_d1_state_key(cid),
                        &encoded,
                        parsed.ts,
                    )
                })?;
            }
            return Ok(false);
        };
        let receipt = parsed
            .entry
            .get("sequencerReceipt")
            .filter(|v| v.is_object())
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "I13: quarantined channel applicationEntry {msg_id} missing sequencerReceipt"
                ))
            })?;
        let entry_id = parsed
            .entry
            .get("entryId")
            .and_then(Value::as_str)
            .unwrap_or(msg_id);
        let receipt_key = self
            .receipt_key_for(session.session_token, &convo.sequencer_did, receipt)
            .await?;
        let entry_seq = parsed.entry_seq;
        let ts = parsed.ts;
        db.write_tx(|tx| {
            let mut c = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let verified = chat_wire::verify_pruned_application_receipt(
                receipt,
                receipt_key.as_slice(),
                &c.sequencer_did,
                cid,
                &c.group_id,
                entry_id,
                entry_seq,
            )?;
            if verified.generation != c.generation {
                return Err(MLSError::Cryptography(
                    "I13: quarantined channel entry receipt generation mismatch".into(),
                ));
            }
            let record = channel_scaling::ChannelD1QuarantineRecord {
                conversation_id: cid.to_owned(),
                seq: entry_seq,
                entry_id: entry_id.to_owned(),
                claimed_sender_did: claimed_did.to_owned(),
                claimed_device_id: claimed_dev.to_owned(),
                reason: reason.clone(),
                recorded_at_ms: ts,
            };
            tx.put_account_meta(
                &channel_scaling::channel_d1_quarantine_key(cid, entry_seq),
                &serde_json::to_string(&record)?,
                ts,
            )?;
            let mut d1_state = channel_d1_state(tx, cid)?;
            d1_state.upsert_leaf(
                claimed_did,
                claimed_dev,
                leaf_key.as_deref().unwrap_or_default(),
                channel_scaling::ChannelD1LeafStatus::Failed {
                    reason: reason.clone(),
                },
                ts,
            );
            tx.put_account_meta(
                &channel_scaling::channel_d1_state_key(cid),
                &serde_json::to_string(&d1_state)?,
                ts,
            )?;
            c.last_seq = c.last_seq.max(entry_seq);
            c.updated_at_ms = ts;
            tx.upsert_conversation(&c)
        })?;
        Ok(true)
    }

    fn apply_pruned_application_entry(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        parsed: &ParsedPipelineEntry<'_>,
        expected_rcpt_entry_id: &str,
        rcpt_val: &Value,
        rcpt_sec1: &[u8],
    ) -> Result<(), MLSError> {
        let entry_seq = parsed.entry_seq;
        let ts = parsed.ts;
        let db = self.require_db_mls()?;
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
            if pruned.sender_did != self.account_did || pruned.sender_device_id != canonical_dev_id
            {
                record_wasm_peer_send_counter(
                    tx,
                    &PeerSendCounterEntry {
                        cid,
                        generation: pruned.generation,
                        epoch: pruned.epoch,
                        seq: entry_seq,
                        sender_did: &pruned.sender_did,
                        sender_device_id: &pruned.sender_device_id,
                        send_counter: None,
                        recorded_at_ms: ts,
                    },
                )?;
            }
            c.last_seq = c.last_seq.max(entry_seq);
            c.updated_at_ms = ts;
            tx.upsert_conversation(&c)
        })
    }

    fn resolve_application_peer_counter(
        &self,
        cid: &str,
        canonical_dev_id: &str,
        body: &Value,
    ) -> Result<Option<(i64, i64, String, String, u64)>, MLSError> {
        let db = self.require_db_mls()?;
        let sender_did = body["actorDid"].as_str().unwrap_or_default();
        let sender_device_id = body["actorDeviceId"].as_str().unwrap_or_default();
        if sender_did == self.account_did && sender_device_id == canonical_dev_id {
            return Ok(None);
        }
        let send_counter = body["sendCounter"].as_u64().ok_or_else(|| {
            MLSError::Cryptography("applicationSendBody missing sendCounter".into())
        })?;
        let generation = body["prior"]["generation"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("applicationSendBody prior missing generation".into())
        })?;
        let epoch = body["prior"]["epoch"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("applicationSendBody prior missing epoch".into())
        })?;
        let key =
            chat_wire::peer_send_counter_key(cid, generation, epoch, sender_did, sender_device_id);
        let last = db.backend().get_account_meta(&key)?;
        chat_wire::verify_next_peer_send_counter(last.as_deref(), send_counter)?;
        Ok(Some((
            generation,
            epoch,
            sender_did.to_owned(),
            sender_device_id.to_owned(),
            send_counter,
        )))
    }
}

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

struct EntryLoopState<'a> {
    entry_idx: usize,
    expected_next_seq: i64,
    pass: &'a mut EntryPass,
    channel: ChannelEntryPass,
}

/// What one entry pass knows about a channel's senders before it applies anything.
struct ChannelEntryPass {
    is_channel: bool,
    /// Senders whose PDS device proof failed authoritatively, with the reason.
    pds_failures: BTreeMap<String, String>,
    deleting_dids: BTreeSet<String>,
}

struct EntryDidPrewarm {
    peer_map: BTreeMap<String, Vec<(String, Vec<u8>)>>,
    cached_dids: BTreeSet<String>,
    channel: ChannelEntryPass,
}

fn channel_d1_state(
    backend: &impl WasmSqlBackend,
    cid: &str,
) -> Result<catbird_mls::client::channel_scaling::ChannelD1VerificationState, MLSError> {
    Ok(backend
        .get_account_meta(&catbird_mls::client::channel_scaling::channel_d1_state_key(
            cid,
        ))?
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default())
}

struct ParsedPipelineEntry<'a> {
    entry: &'a Value,
    entry_seq: i64,
    entry_type: &'a str,
    signed_req: &'a Value,
    body: &'a Value,
    body_type: &'a str,
    ts: i64,
    is_application: bool,
}

//! C33 direct request import, acceptance, decline, and opening archive handling.

#[allow(unused_imports)]
use super::*;

fn acceptance_refused(what: impl std::fmt::Display) -> MLSError {
    MLSError::Cryptography(format!("C33 acceptance: {what}"))
}

impl WasmMlsClient {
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
    pub(super) async fn verify_synced_direct_request_acceptance(
        &self,
        session: &SyncSessionContext<'_>,
        cid: &str,
        entry: &Value,
        entry_seq: i64,
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
    ) -> Result<Value, MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            ..
        } = *session;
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

    pub(super) async fn import_incoming_c33_direct_request(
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

        let verified = self
            .verify_c33_opening_publication(session_token, canonical_dev_id, cid, raw_dr_entry)
            .await?;
        let receipt_verified = self
            .verify_c33_opening_receipts(session_token, canonical_dev_id, raw_dr_entry, &verified)
            .await?;
        self.persist_imported_c33_direct_request(cid, ts, &verified, receipt_verified)?;
        Ok(true)
    }

    async fn verify_c33_opening_publication(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        cid: &str,
        raw_dr_entry: &Value,
    ) -> Result<VerifiedC33OpeningPublication, MLSError> {
        let pub_wrapper = raw_dr_entry
            .get("signedRequest")
            .or_else(|| raw_dr_entry.get("directRequest"))
            .unwrap_or(raw_dr_entry);
        let p_body = pub_wrapper.get("body").unwrap_or(pub_wrapper);
        let sender_did = p_body
            .get("actorDid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MLSError::Cryptography("C33 entry missing actorDid".into()))?
            .to_owned();
        let sender_device_id = p_body
            .get("actorDeviceId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MLSError::Cryptography("C33 entry missing actorDeviceId".into()))?
            .to_owned();
        let request_id = p_body
            .get("requestId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| MLSError::Cryptography("C33 entry missing requestId".into()))?
            .to_owned();
        let first_message_id = p_body
            .get("firstMessageId")
            .and_then(|v| v.as_str())
            .unwrap_or(request_id.as_str())
            .to_owned();

        let mut peer_map: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();
        peer_map.insert(
            sender_did.clone(),
            self.verify_peer_device_keys_via_pds(session_token, &sender_did)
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
            || vp["actorDid"].as_str() != Some(sender_did.as_str())
            || vp["actorDeviceId"].as_str() != Some(sender_device_id.as_str())
            || (vp["actorDid"].as_str() != Some(self.account_did.as_str())
                && vp["recipientDid"].as_str() != Some(self.account_did.as_str()))
        {
            return Err(MLSError::Cryptography(
                "C33 publication conversation/participant mismatch".into(),
            ));
        }
        let recipient_did = vp["recipientDid"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("C33 missing recipientDid".into()))?
            .to_owned();
        let is_incoming = sender_did != self.account_did;
        if !peer_map.contains_key(&recipient_did) {
            let pairs = self
                .verify_peer_device_keys_via_pds(session_token, &recipient_did)
                .await?;
            peer_map.insert(recipient_did.clone(), pairs);
        }
        let effective_seq_did = self
            .resolve_direct_request_coordinator(session_token, &sender_did, &recipient_did)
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
        original_sender_attestation.verify(cid, &first_message_id, &opening_commitment)?;

        let bootstrap = DirectRequestBootstrap {
            context_json,
            context_hash,
            coordinates: vp["next"].clone(),
            import_until,
            expected_package_refs: refs,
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
        let preparation_request_digest: [u8; 32] =
            chat_wire::json_bytes(&vp["preparationRequestDigest"])?
                .try_into()
                .map_err(|_| {
                    MLSError::Cryptography("C33 preparation digest must be 32 bytes".into())
                })?;
        let coords_canon = chat_wire::canonicalize_wire_coordinate(&vp["next"], Some(cid))?;
        let coords_str =
            serde_json::to_string(&coords_canon).map_err(|e| MLSError::Internal(e.to_string()))?;
        let metadata_snapshot_str =
            serde_json::to_string(&artifact["metadataSnapshot"]).map_err(|error| {
                MLSError::Internal(format!("serialize C33 metadata snapshot: {error}"))
            })?;
        let pub_norm_str = String::from_utf8(pub_norm_bytes.clone())
            .map_err(|e| MLSError::Internal(format!("C33 pub UTF-8: {e}")))?;

        Ok(VerifiedC33OpeningPublication {
            sender_did,
            sender_device_id,
            recipient_did,
            request_id,
            first_message_id,
            is_incoming,
            effective_seq_did,
            peer_map,
            candidate_key,
            pub_norm_bytes,
            pub_norm_str,
            preparation_request_digest,
            local_pkg_ref,
            import_until,
            bootstrap,
            coords_str,
            metadata_snapshot_str,
        })
    }

    async fn verify_c33_opening_receipts(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        raw_dr_entry: &Value,
        pub_data: &VerifiedC33OpeningPublication,
    ) -> Result<VerifiedC33OpeningReceipts, MLSError> {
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
            .resolve_did_document(session_token, &pub_data.effective_seq_did)
            .await?
            .ok_or_else(|| {
                MLSError::Cryptography("C33 receipt authority document unavailable".into())
            })?;
        let receipt_method = publication_receipt
            .pointer("/body/keyId")
            .and_then(Value::as_str)
            .ok_or_else(|| MLSError::Cryptography("C33 outcome missing receipt keyId".into()))?;
        let receipt_key = dr_transcript::resolve_direct_request_receipt_key_for_authority(
            &pub_data.effective_seq_did,
            &authority_doc,
            receipt_method,
        )
        .map_err(|e| MLSError::Cryptography(format!("C33 receipt key: {e}")))?;
        let entry_receipt = raw_dr_entry.get("sequencerReceipt").ok_or_else(|| {
            MLSError::Cryptography("C33 entry missing I13 sequencerReceipt".into())
        })?;
        let sequencer_receipt_key = chat_wire::decode_p256_sec1_from_did_doc(
            &authority_doc,
            &pub_data.effective_seq_did,
            chat_wire::sequencer_receipt_kid(&pub_data.effective_seq_did, entry_receipt)?,
        )?;
        let (entry_seq, _, dr_rcpt_json) =
            catbird_mls::direct_request_bootstrap::verify_opening_receipt(
                &pub_data.bootstrap,
                entry_receipt,
                &pub_data.effective_seq_did,
                &sequencer_receipt_key,
            )?;
        let (_, _, outcome_rcpt_json) =
            catbird_mls::direct_request_bootstrap::verify_opening_receipt(
                &pub_data.bootstrap,
                &publication_receipt["body"]["receipt"]["sequencerReceipt"],
                &pub_data.effective_seq_did,
                &sequencer_receipt_key,
            )?;
        let entry_seq = i64::try_from(entry_seq)
            .map_err(|_| MLSError::Cryptography("C33 entry sequence overflow".into()))?;
        if raw_dr_entry["seq"].as_i64() != Some(entry_seq)
            || dr_rcpt_json != outcome_rcpt_json
            || raw_dr_entry["entryId"].as_str() != Some(pub_data.first_message_id.as_str())
        {
            return Err(MLSError::Cryptography(
                "C33 entry and outcome receipt mismatch".into(),
            ));
        }
        let welcome_input = DirectRequestWelcomeInput {
            bootstrap: pub_data.bootstrap.clone(),
            publication_request: pub_data.pub_norm_bytes.clone(),
            actor_signature_public_key: pub_data.candidate_key.clone(),
            preparation_request_digest: pub_data.preparation_request_digest,
            local_identity: format!("{}#{}", self.account_did, canonical_dev_id).into_bytes(),
            local_package_ref: pub_data.local_pkg_ref.clone().ok_or_else(|| {
                MLSError::Cryptography("C33 Welcome was not addressed to this device".into())
            })?,
            published_receipt: serde_json::to_vec(&publication_receipt)
                .map_err(|e| MLSError::Internal(e.to_string()))?,
            receipt_authority_did: pub_data.effective_seq_did.clone(),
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
        Ok(VerifiedC33OpeningReceipts {
            entry_seq,
            dr_rcpt_json,
            welcome_input,
        })
    }

    fn persist_imported_c33_direct_request(
        &self,
        cid: &str,
        ts: i64,
        pub_data: &VerifiedC33OpeningPublication,
        receipts: VerifiedC33OpeningReceipts,
    ) -> Result<(), MLSError> {
        let db = self.require_db_mls()?;
        let entry_seq = receipts.entry_seq;
        let dr_rcpt_json = receipts.dr_rcpt_json;
        let welcome_input = receipts.welcome_input;
        db.write_tx(|tx| {
            // Workstream C `C-Q1` (`openmls#2316`): stage Welcome strictly in a copy-on-write
            // `KvWriteOverlay` so a damaged or unauthorized Welcome NEVER deletes a one-time
            // `KeyPackageBundle` from OPFS SQLite; apply the batch only after full verification.
            let overlay = KvWriteOverlay::new(tx);
            let (group_id, epoch, intro_json, opening, expected_member_dids) = {
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
                let mls_welcome = MlsMessageIn::tls_deserialize_exact(&pub_data.bootstrap.welcome)
                    .map_err(|e| {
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
                    &pub_data.peer_map,
                )?;
                let mut group = staged
                    .into_group(&provider)
                    .map_err(|e| MLSError::Cryptography(format!("into_group C33: {e:?}")))?;
                for m in group.members() {
                    chat_wire::verify_leaf_pds_map_i4(
                        m.credential.serialized_content(),
                        m.signature_key.as_slice(),
                        &pub_data.peer_map,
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
                &pub_data.effective_seq_did,
                cid,
                0,
            ));
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group_id.clone(),
                generation: 0,
                epoch,
                last_seq: entry_seq,
                sequencer_did: pub_data.effective_seq_did.clone(),
                space_uri: space_uri.clone(),
                title: None,
                unread_count: i64::from(pub_data.is_incoming),
                updated_at_ms: ts,
            })?;
            tx.put_account_meta(
                &format!("conversation_coords:{cid}"),
                &pub_data.coords_str,
                ts,
            )?;
            tx.put_account_meta(
                &format!("c33_publication_json:{cid}"),
                &pub_data.pub_norm_str,
                ts,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{cid}"),
                &pub_data.metadata_snapshot_str,
                ts,
            )?;
            tx.put_account_meta(
                &crate::security_policy::conversation_kind_key(cid),
                "direct",
                ts,
            )?;
            let mut c33_roster = serde_json::Map::new();
            c33_roster.insert(
                pub_data.sender_did.clone(),
                json!({ "role": "admin", "status": "active" }),
            );
            c33_roster.insert(
                pub_data.recipient_did.clone(),
                json!({ "role": "admin", "status": "pending" }),
            );
            store_roster(tx, cid, &Value::Object(c33_roster), ts)?;
            tx.put_labyrinth_state(
                &format!("c33_opening_receipt:{cid}:{}", pub_data.first_message_id),
                dr_rcpt_json.as_bytes(),
                ts,
            )?;
            tx.upsert_request(&RequestRow {
                request_id: pub_data.request_id.clone(),
                conversation_id: cid.to_string(),
                sender_did: pub_data.sender_did.clone(),
                recipient_did: pub_data.recipient_did.clone(),
                consent: if pub_data.is_incoming {
                    "incomingPending".to_string()
                } else {
                    "outgoingPending".to_string()
                },
                first_message_id: Some(pub_data.first_message_id.clone()),
                first_message_archived: false,
                payload_json: intro_json.clone(),
                expires_at_ms: (pub_data.import_until as i64).saturating_mul(1000),
                updated_at_ms: ts,
            })?;
            tx.insert_message(&MessageRow {
                message_id: pub_data.first_message_id.clone(),
                conversation_id: cid.to_string(),
                group_id: group_id.clone(),
                epoch,
                seq: entry_seq,
                sender_did: pub_data.sender_did.clone(),
                sender_device_id: pub_data.sender_device_id.clone(),
                plaintext_json: intro_json.clone(),
                created_at_ms: ts,
                is_own: !pub_data.is_incoming,
            })?;
            if let Some(opening) = opening.filter(|_| pub_data.is_incoming) {
                let staged_opening = QueuedLabyrinthArchivePayload {
                    version: 1,
                    message_id: pub_data.first_message_id.clone(),
                    conversation_id: cid.to_string(),
                    group_id_hex: hex::encode(&group_id),
                    epoch,
                    seq: entry_seq,
                    expected_member_dids,
                    sender_did: pub_data.sender_did.clone(),
                    sender_device_id: pub_data.sender_device_id.clone(),
                    sequencer_did: pub_data.effective_seq_did.clone(),
                    space_uri,
                    plaintext_json: intro_json,
                    labyrinth_frame_json: String::from_utf8(opening.canonical_payload_bytes)
                        .map_err(|e| {
                            MLSError::Cryptography(format!("C33 canonical opening frame: {e}"))
                        })?,
                    mls_ciphertext_b64: STANDARD.encode(&pub_data.bootstrap.initial_ciphertext),
                    frame_nonce_b64: Some(STANDARD.encode(opening.frame_nonce)),
                    sequencer_receipt_json: Some(dr_rcpt_json),
                    original_sender_attestation_json: Some(
                        serde_json::to_string(&pub_data.bootstrap.original_sender_attestation)
                            .map_err(|error| {
                                MLSError::Internal(format!(
                                    "serialize C33 original sender attestation: {error}"
                                ))
                            })?,
                    ),
                    created_at_ms: ts,
                };
                tx.put_labyrinth_state(
                    &format!("native.message:{cid}:{}", pub_data.first_message_id),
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
            if let Some(marker) = tx.applied_deletion_marker(cid, &pub_data.sender_did)? {
                tx.purge_covered_account_data(cid, &pub_data.sender_did, &marker)?;
            }
            Ok(())
        })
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
}

struct VerifiedC33OpeningPublication {
    sender_did: String,
    sender_device_id: String,
    recipient_did: String,
    request_id: String,
    first_message_id: String,
    is_incoming: bool,
    effective_seq_did: String,
    peer_map: BTreeMap<String, Vec<(String, Vec<u8>)>>,
    candidate_key: Vec<u8>,
    pub_norm_bytes: Vec<u8>,
    pub_norm_str: String,
    preparation_request_digest: [u8; 32],
    local_pkg_ref: Option<Vec<u8>>,
    import_until: u64,
    bootstrap: DirectRequestBootstrap,
    coords_str: String,
    metadata_snapshot_str: String,
}

struct VerifiedC33OpeningReceipts {
    entry_seq: i64,
    dr_rcpt_json: String,
    welcome_input: DirectRequestWelcomeInput,
}

//! Commit verification, control-entry receipt verification, and prior leave resolution.

use super::entry_pipeline::{
    record_wasm_peer_send_counter, ApplicationEntryInput, PeerSendCounterEntry,
};
#[allow(unused_imports)]
use super::*;

impl WasmMlsClient {
    /// `cid`'s local MLS group, the authority control entries verify against. A missing
    /// conversation or group is an error.
    pub(super) fn control_group(&self, cid: &str) -> Result<MlsGroup, MLSError> {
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
    pub(super) fn control_signer_key(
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
    pub(super) async fn verify_control_entry(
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
    pub(super) async fn apply_synced_commit(
        &self,
        session: &SyncSessionContext<'_>,
        cid: &str,
        entry: &Value,
        kind: SignedMutationKind,
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
    ) -> Result<bool, MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            ..
        } = *session;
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
                session,
                &sequencer_did,
                cid,
                leave_req_id,
                entry_seq,
            )
            .await?
        } else {
            None
        };
        let mut batch_leaves = Vec::new();
        if !own && kind == SignedMutationKind::BatchMembershipFulfillment {
            let leave_ids: BTreeSet<&str> = body
                .pointer("/manifest/leaveRequestIds")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            for leave_id in leave_ids {
                batch_leaves.extend(
                    self.resolve_verified_prior_leave_request(
                        session,
                        &sequencer_did,
                        cid,
                        leave_id,
                        entry_seq,
                    )
                    .await?,
                );
            }
        }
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
        let commit_ctx = SyncedCommitTxContext {
            cid,
            canonical_dev_id,
            entry,
            entry_seq,
            kind,
            policy_kind,
            body: &body,
            next: &next,
            canonical_prior: &canonical_prior,
            commit: &commit,
            own_leaf: &own_leaf,
            peer_map,
            verified_prior_leave: verified_prior_leave.as_ref(),
            batch_leaves: &batch_leaves,
            ts,
        };
        let kicked = self.require_db_mls()?.write_tx(|tx| {
            let mut c = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let group_id = GroupId::from_slice(&c.group_id);
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let mut group = MlsGroup::load(provider.storage(), &group_id)
                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                .ok_or_else(|| refused("no local MLS group"))?;
            let (kicked, merged) = if own {
                match apply_own_synced_commit_in_tx(tx, &provider, &mut group, &mut c, &commit_ctx)?
                {
                    OwnCommitOutcome::AlreadyApplied => return Ok(false),
                    OwnCommitOutcome::Applied { merged } => (false, merged),
                }
            } else {
                let kicked = self.apply_peer_synced_commit_in_tx(
                    tx,
                    &provider,
                    &mut group,
                    &mut c,
                    &commit_ctx,
                    &mut leaf_events,
                )?;
                (kicked, true)
            };
            finalize_synced_commit_in_tx(
                tx,
                &provider,
                &self.account_did,
                &group,
                &mut c,
                &commit_ctx,
                kicked,
                merged,
            )?;
            Ok(kicked)
        })?;
        for event in leaf_events {
            self.notify_platform_change(event);
        }
        Ok(kicked)
    }

    fn apply_peer_synced_commit_in_tx(
        &self,
        tx: &SqliteConn,
        provider: &OpenMlsKvProvider<impl catbird_mls::storage::KvBackend>,
        group: &mut MlsGroup,
        c: &mut ConversationRow,
        ctx: &SyncedCommitTxContext<'_>,
        leaf_events: &mut Vec<catbird_mls::client::traits::PlatformChangeEvent>,
    ) -> Result<bool, MLSError> {
        let refused = |what: &str| MLSError::Cryptography(format!("Commit entry: {what}"));
        let prior_metadata = wasm_archive_policy::metadata_snapshot_plaintext_for_carry_forward(
            tx, ctx.cid, group, provider,
        );
        let message = MlsMessageIn::tls_deserialize_exact(ctx.commit)
            .map_err(|e| refused(&format!("deserialize: {e:?}")))?
            .try_into_protocol_message()
            .map_err(|e| refused(&format!("protocol message: {e:?}")))?;
        if message.epoch() != group.epoch() {
            return Err(refused("not for the local epoch"));
        }
        let sequenced_at_ms = ctx.entry["sequencerReceipt"]["issuedAtMs"]
            .as_i64()
            .ok_or_else(|| refused("receipt has no issuance time"))?;
        let processed = group
            .process_message_with_lifetime_policy(
                provider,
                message,
                LeafNodeLifetimePolicy::VerifyAt(sequenced_at_ms.max(0) as u64 / 1000),
            )
            .map_err(|e| refused(&format!("process: {e:?}")))?;
        let actor = format!(
            "{}#{}",
            ctx.body["actorDid"].as_str().unwrap_or_default(),
            ctx.body["actorDeviceId"].as_str().unwrap_or_default()
        );
        if processed.credential().serialized_content() != actor.as_bytes() {
            return Err(refused("its MLS sender is not the signed actor"));
        }
        let sender = processed.sender().clone();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err(refused("carries no MLS Commit"));
        };
        chat_wire::verify_staged_commit_pds_map_i4(group, &sender, &staged, ctx.peer_map)?;
        let (proposals, prior_leaves) = crate::security_policy::extract_staged_commit_proposals(
            group,
            &sender,
            &staged,
            provider.crypto(),
        )
        .map_err(map_commit_auth_err)?;
        let roster = stored_roster(tx, ctx.cid)?;
        crate::security_policy::verify_commit_manifest_and_authorization_with(
            &crate::security_policy::CommitManifestVerification {
                cid: ctx.cid,
                kind: ctx.policy_kind,
                entry_seq: ctx.entry_seq,
                body: ctx.body,
                proposals: &proposals,
                prior_group_leaves: &prior_leaves,
                stored_roster: roster.as_ref(),
                verified_prior_leave: ctx.verified_prior_leave,
                canonical_body_prior: Some(ctx.canonical_prior),
                batch_leaves: Some(crate::security_policy::BatchLeaveConsents {
                    records: ctx.batch_leaves,
                    sequenced_at_ms,
                    is_channel: is_channel_in_tx(tx, ctx.cid)?,
                }),
            },
        )
        .map_err(map_commit_auth_err)?;
        let kicked = staged.self_removed()
            || staged.remove_proposals().any(|proposal| {
                let removed = proposal.remove_proposal().removed();
                group.members().any(|member| {
                    member.index == removed
                        && member.credential.serialized_content() == ctx.own_leaf
                })
            });
        let mut newly_added_d1_leaves: Vec<(String, String, Vec<u8>)> = Vec::new();
        if !kicked {
            for add_prop in staged.add_proposals() {
                let leaf_node = add_prop.add_proposal().key_package().leaf_node();
                if let Ok((added_did, added_dev)) = crate::security_policy::split_leaf_credential(
                    leaf_node.credential().serialized_content(),
                ) {
                    newly_added_d1_leaves.push((
                        added_did.clone(),
                        added_dev.clone(),
                        leaf_node.signature_key().as_slice().to_vec(),
                    ));
                    if added_did == self.account_did {
                        if added_dev != ctx.canonical_dev_id {
                            let expected_hex = hex::encode(leaf_node.signature_key().as_slice());
                            let recognized =
                                tx.get_account_meta(&format!("recognized_own_device:{added_dev}"))?;
                            if recognized.as_deref() != Some(expected_hex.as_str()) {
                                leaf_events.push(
                                    catbird_mls::client::traits::PlatformChangeEvent::UnexpectedOwnLeafAdded {
                                        conversation_id: ctx.cid.to_owned(),
                                        device_id: added_dev,
                                    },
                                );
                            }
                        }
                    } else {
                        leaf_events.push(
                            catbird_mls::client::traits::PlatformChangeEvent::PeerDeviceAdded {
                                conversation_id: ctx.cid.to_owned(),
                                peer_did: added_did,
                                device_id: added_dev,
                            },
                        );
                    }
                }
            }
        }
        group
            .merge_staged_commit(provider, *staged)
            .map_err(|e| refused(&format!("merge: {e:?}")))?;
        if !kicked {
            chat_wire::require_coordinate_names_group(ctx.next, group, provider)?;
        } else if chat_wire::json_bytes(&ctx.next["groupId"])? != group.group_id().as_slice()
            || ctx.next["epoch"].as_u64() != Some(group.epoch().as_u64())
        {
            return Err(refused("next does not name the merged group"));
        }
        if ctx.next["generation"].as_i64() != Some(c.generation)
            || ctx.next["stateVersion"].as_i64()
                != ctx.body["prior"]["stateVersion"]
                    .as_i64()
                    .and_then(|version| version.checked_add(1))
        {
            return Err(refused(
                "next is not the local generation one stateVersion on",
            ));
        }
        if !kicked {
            let prior_metadata = prior_metadata?;
            let snapshot = &ctx.body["metadataSnapshot"];
            let decrypted = wasm_archive_policy::decrypt_metadata_snapshot_for_current_group(
                tx, ctx.cid, snapshot, group, provider,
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
                ctx.cid,
                decrypted
                    .metadata_version
                    .try_into()
                    .map_err(|_| refused("metadata version overflows local storage"))?,
                decrypted
                    .epoch
                    .try_into()
                    .map_err(|_| refused("metadata epoch overflows local storage"))?,
                &decrypted.metadata,
                ctx.ts,
            )?;
            c.title = row.title.clone();
            tx.upsert_group_metadata(&row)?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{}", ctx.cid),
                &snapshot.to_string(),
                ctx.ts,
            )?;
        }
        if !kicked && is_channel_in_tx(tx, ctx.cid)? {
            record_channel_commit_leaves_in_tx(tx, group, ctx, &newly_added_d1_leaves)?;
        }
        Ok(kicked)
    }

    pub(crate) async fn resolve_verified_prior_leave_request(
        &self,
        session: &SyncSessionContext<'_>,
        sequencer_did: &str,
        cid: &str,
        leave_request_id: &str,
        before_seq: i64,
    ) -> Result<Option<crate::security_policy::VerifiedLeaveRequestRecord>, MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            ..
        } = *session;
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
                        issued_at_ms: entry["sequencerReceipt"]["issuedAtMs"].as_i64(),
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

    pub(super) async fn verify_application_prior_or_flag_fork(
        &self,
        session: &SyncSessionContext<'_>,
        check: &ApplicationPriorCheck<'_>,
    ) -> Result<(), MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            ..
        } = *session;
        let ApplicationPriorCheck {
            cid,
            entry_seq,
            entry_id,
            body,
            receipt,
            peer_map,
        } = *check;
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

    /// A stored message re-presented by a sequenced entry. Its `I13` receipt must verify against
    /// the retained frame, nonce and original-sender attestation exactly as at first delivery,
    /// and the display row must still be the plaintext that evidence authenticated, before the
    /// cursor moves.
    pub(super) fn finish_received_archive_evidence(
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
                    &PeerSendCounterEntry {
                        cid,
                        generation: convo.generation,
                        epoch: evidence.epoch,
                        seq: evidence.seq,
                        sender_did: &evidence.sender_did,
                        sender_device_id: &evidence.sender_device_id,
                        send_counter: evidence.send_counter,
                        recorded_at_ms: evidence.recorded_at_ms,
                    },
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

    pub(super) fn record_undecryptable_application_gap(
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
}

/// Inputs for checking an application entry's `prior` coordinate or flagging an epoch fork.
pub(super) struct ApplicationPriorCheck<'a> {
    pub(super) cid: &'a str,
    pub(super) entry_seq: i64,
    pub(super) entry_id: &'a str,
    pub(super) body: &'a Value,
    pub(super) receipt: &'a Value,
    pub(super) peer_map: &'a BTreeMap<String, Vec<(String, Vec<u8>)>>,
}

enum OwnCommitOutcome {
    AlreadyApplied,
    Applied { merged: bool },
}

struct SyncedCommitTxContext<'a> {
    cid: &'a str,
    canonical_dev_id: &'a str,
    entry: &'a Value,
    entry_seq: i64,
    kind: SignedMutationKind,
    policy_kind: crate::security_policy::CommitKindPolicy,
    body: &'a Value,
    next: &'a Value,
    canonical_prior: &'a Value,
    commit: &'a [u8],
    own_leaf: &'a [u8],
    peer_map: &'a BTreeMap<String, Vec<(String, Vec<u8>)>>,
    verified_prior_leave: Option<&'a crate::security_policy::VerifiedLeaveRequestRecord>,
    batch_leaves: &'a [crate::security_policy::VerifiedLeaveRequestRecord],
    ts: i64,
}

fn apply_own_synced_commit_in_tx(
    tx: &SqliteConn,
    provider: &OpenMlsKvProvider<impl catbird_mls::storage::KvBackend>,
    group: &mut MlsGroup,
    c: &mut ConversationRow,
    ctx: &SyncedCommitTxContext<'_>,
) -> Result<OwnCommitOutcome, MLSError> {
    let refused = |what: &str| MLSError::Cryptography(format!("Commit entry: {what}"));
    let (Some(generation), Some(epoch)) =
        (ctx.next["generation"].as_i64(), ctx.next["epoch"].as_u64())
    else {
        return Err(refused("own next coordinate"));
    };
    let local_epoch = group.epoch().as_u64();
    if generation < c.generation || (generation == c.generation && epoch < local_epoch) {
        // An older echo closing a sequence gap behind a later durable Commit.
        c.last_seq = c.last_seq.max(ctx.entry_seq);
        c.updated_at_ms = ctx.ts;
        tx.upsert_conversation(c)?;
        return Ok(OwnCommitOutcome::AlreadyApplied);
    }
    if generation != c.generation {
        return Err(refused("own Commit is not for the local generation"));
    }
    let transition_id = ctx.body["transitionId"].as_str().unwrap_or_default();
    let journal = get_commit_transition(tx, ctx.cid, transition_id)?;
    let mut merged = false;
    match journal {
        Some(pending) => {
            let digest: [u8; 32] = Sha256::digest(ctx.commit).into();
            if pending.conversation_id != ctx.cid
                || pending.commit_sha256 != digest
                || chat_wire::canonicalize_wire_coordinate(&pending.next, None)? != *ctx.next
            {
                return Err(refused("journal does not match the sequenced own Commit"));
            }
            if local_epoch < epoch {
                // The staged state applies only over the prior it was staged from.
                let prior = chat_wire::canonicalize_wire_coordinate(&pending.prior, None)?;
                if prior["generation"].as_i64() != Some(c.generation)
                    || chat_wire::require_coordinate_names_group(&prior, group, provider).is_err()
                {
                    return Err(refused(
                        "journal is not staged from the local prior MLS state",
                    ));
                }
                pending.kv_batch.apply(tx)?;
                let group_id = GroupId::from_slice(&c.group_id);
                *group = MlsGroup::load(provider.storage(), &group_id)
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    .ok_or_else(|| refused("no local MLS group"))?;
                merged = true;
                if ctx.kind == SignedMutationKind::CommitTransition {
                    if let Some(target_did) = &pending.removed_participant_did {
                        crate::wasm_client_mutations::put_participant_removal(
                            tx, ctx.cid, target_did,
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
    chat_wire::require_coordinate_names_group(ctx.next, group, provider)?;
    tx.put_account_meta(
        &format!("metadata_snapshot_json:{}", ctx.cid),
        &ctx.body["metadataSnapshot"].to_string(),
        ctx.ts,
    )?;
    Ok(OwnCommitOutcome::Applied { merged })
}

fn is_channel_in_tx(tx: &SqliteConn, cid: &str) -> Result<bool, MLSError> {
    Ok(tx
        .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
        .is_some_and(|kind| kind == "channel"))
}

/// Track the `D-1` state, leaf count and update-path size of a merged channel Commit.
fn record_channel_commit_leaves_in_tx(
    tx: &SqliteConn,
    group: &MlsGroup,
    ctx: &SyncedCommitTxContext<'_>,
    newly_added: &[(String, String, Vec<u8>)],
) -> Result<(), MLSError> {
    use catbird_mls::client::channel_scaling;
    let d1_key = channel_scaling::channel_d1_state_key(ctx.cid);
    let mut d1_state: channel_scaling::ChannelD1VerificationState = tx
        .get_account_meta(&d1_key)?
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    for (added_did, added_dev, added_key) in newly_added {
        d1_state.upsert_leaf(
            added_did,
            added_dev,
            added_key,
            channel_scaling::ChannelD1LeafStatus::Verified,
            ctx.ts,
        );
    }
    let live_leaves: Vec<(String, String, Vec<u8>)> = group
        .members()
        .filter_map(|m| {
            chat_wire::parse_scoped_credential_did_device(m.credential.serialized_content())
                .ok()
                .map(|(did, device)| (did, device, m.signature_key))
        })
        .collect();
    d1_state.sync_with_live_leaves(&live_leaves, ctx.ts);
    tx.put_account_meta(&d1_key, &serde_json::to_string(&d1_state)?, ctx.ts)?;
    tx.put_account_meta(
        &channel_scaling::channel_leaf_count_key(ctx.cid),
        &live_leaves.len().to_string(),
        ctx.ts,
    )?;
    if let Ok(ct_count) = channel_scaling::count_commit_update_path_ciphertexts(ctx.commit) {
        tx.put_account_meta(
            &channel_scaling::channel_last_commit_ct_key(ctx.cid),
            &ct_count.to_string(),
            ctx.ts,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finalize_synced_commit_in_tx(
    tx: &SqliteConn,
    provider: &OpenMlsKvProvider<impl catbird_mls::storage::KvBackend>,
    account_did: &str,
    group: &MlsGroup,
    c: &mut ConversationRow,
    ctx: &SyncedCommitTxContext<'_>,
    kicked: bool,
    merged: bool,
) -> Result<(), MLSError> {
    if let Some(prior) = ctx.body["prior"]["epoch"].as_u64() {
        advance_wasm_counter_epoch(tx, ctx.cid, c.generation, prior, group, ctx.ts)?;
    }
    // An own Commit that its verified answer already applied moved the era then.
    if merged && !kicked && is_channel_in_tx(tx, ctx.cid)? {
        let factors = catbird_mls::client::channel_archive::extract_commit_era_factors(
            ctx.kind, ctx.body, false,
        );
        crate::wasm_channel_archive::apply_channel_commit_era_tx(
            tx,
            group,
            provider,
            ctx.cid,
            c.generation.max(0) as u64,
            &factors,
            account_did,
            ctx.ts,
        )?;
    }
    c.epoch = group.epoch().as_u64() as i64;
    tx.put_account_meta(
        &format!("conversation_coords:{}", ctx.cid),
        &ctx.next.to_string(),
        ctx.ts,
    )?;
    // The Commit moved the coordinate: it consumed or superseded any leaf-recovery
    // authorization, and ends the invitations of the participants it removes.
    tx.delete_account_meta(&chat_wire::leaf_recovery_authorization_key(ctx.cid))?;
    let removed_dids = chat_wire::removed_participants(ctx.kind, ctx.body);
    for did in &removed_dids {
        tx.put_account_meta(
            &chat_wire::invitation_closed_key(ctx.cid, did),
            &ctx.entry_seq.to_string(),
            ctx.ts,
        )?;
    }
    if ctx.kind == SignedMutationKind::CommitTransition {
        record_invite_link_removals(tx, ctx.cid, &removed_dids, ctx.entry_seq, ctx.ts)?;
        record_removed_dids_in_timeline(tx, ctx.cid, ctx.entry_seq, &removed_dids, ctx.ts)?;
    } else if ctx.kind == SignedMutationKind::LeaveCommitFulfillment {
        purge_pending_join_adds_for_dids(tx, ctx.cid, &removed_dids, ctx.ts)?;
        record_removed_dids_in_timeline(tx, ctx.cid, ctx.entry_seq, &removed_dids, ctx.ts)?;
    } else if ctx.kind == SignedMutationKind::LeafRecoveryFulfillment {
        if let Some(rec_id) = ctx.body["recoveryRequestId"].as_str() {
            consume_verified_join_add(tx, ctx.cid, rec_id, ctx.ts)?;
        }
    } else if ctx.kind == SignedMutationKind::BatchMembershipFulfillment {
        for rec_id in ctx
            .body
            .pointer("/manifest/recoveryRequestIds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            consume_verified_join_add(tx, ctx.cid, rec_id, ctx.ts)?;
        }
        let batch_leave_ids: BTreeSet<&str> = ctx
            .body
            .pointer("/manifest/leaveRequestIds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if !removed_dids.is_empty() {
            if batch_leave_ids.is_empty() {
                record_invite_link_removals(tx, ctx.cid, &removed_dids, ctx.entry_seq, ctx.ts)?;
            } else {
                purge_pending_join_adds_for_dids(tx, ctx.cid, &removed_dids, ctx.ts)?;
                for leave_id in &batch_leave_ids {
                    tx.delete_account_meta(&crate::security_policy::verified_leave_request_key(
                        ctx.cid, leave_id,
                    ))?;
                }
            }
            record_removed_dids_in_timeline(tx, ctx.cid, ctx.entry_seq, &removed_dids, ctx.ts)?;
        }
    }
    if merged {
        apply_verified_roster_effects(tx, ctx.cid, ctx.kind, ctx.body, ctx.ts)?;
        if let Some(updated_roster) = stored_roster(tx, ctx.cid)? {
            if is_channel_in_tx(tx, ctx.cid)?
                || tx
                    .get_account_meta(&catbird_mls::workspaces::channel_role_timeline_key(ctx.cid))?
                    .is_some()
            {
                record_roster_roles_in_timeline(
                    tx,
                    ctx.cid,
                    ctx.entry_seq,
                    &updated_roster,
                    ctx.ts,
                )?;
            }
        }
    }
    if ctx.kind == SignedMutationKind::LeaveCommitFulfillment {
        if let Some(leave_req_id) = ctx.body["leaveRequestId"].as_str() {
            tx.delete_account_meta(&crate::security_policy::verified_leave_request_key(
                ctx.cid,
                leave_req_id,
            ))?;
        }
    }
    prune_commit_transitions(tx, ctx.cid, c.generation, c.epoch, kicked)?;
    c.last_seq = c.last_seq.max(ctx.entry_seq);
    c.updated_at_ms = ctx.ts;
    tx.upsert_conversation(c)?;
    Ok(())
}

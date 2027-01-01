//! Signed control entry dispatch (Phase 6 of `apply_fetched_entries`).

use super::*;

pub(super) enum ControlDispatchOutcome {
    Continue,
    BreakPass,
}

pub(super) struct ControlEntryContext<'a> {
    pub(super) session: &'a SyncSessionContext<'a>,
    pub(super) sync_pass: &'a SyncPass<'a>,
    pub(super) convo: &'a ConversationRow,
    pub(super) entry: &'a Value,
    pub(super) signed_req: &'a Value,
    pub(super) entry_seq: i64,
    pub(super) ts: i64,
}

impl WasmMlsClient {
    /// Phase 6 of `apply_fetched_entries`: verify and dispatch a signed control entry.
    ///
    /// Every non-application, non-account-deletion, non-direct-request-acceptance entry is a
    /// signed control entry whose kind comes from its signed body (a relabelled entry is refused)
    /// and verifies under that kind's authority before any effect.
    pub(super) async fn dispatch_signed_control_entry(
        &self,
        ctx: &ControlEntryContext<'_>,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
        pass: &mut EntryPass,
    ) -> Result<ControlDispatchOutcome, MLSError> {
        let cid = ctx.convo.conversation_id.as_str();
        let kind = chat_wire::signed_entry_kind(ctx.entry)?;
        match kind {
            SignedMutationKind::CommitTransition
            | SignedMutationKind::LeafRecoveryFulfillment
            | SignedMutationKind::LeaveCommitFulfillment
            | SignedMutationKind::BatchMembershipFulfillment => {
                pass.was_kicked |= self
                    .apply_synced_commit(ctx.session, cid, ctx.entry, kind, peer_map)
                    .await?;
                self.evict_epoch_roster_cache(&ctx.convo.group_id);
                pass.max_seq = pass.max_seq.max(ctx.entry_seq);
                pass.applied = pass.applied.saturating_add(1);
                Ok(ControlDispatchOutcome::Continue)
            }
            SignedMutationKind::InviteLinkCreate | SignedMutationKind::InviteLinkRevoke => {
                self.apply_invite_link_mutation_entry(ctx, kind, peer_map, pass)
                    .await?;
                Ok(ControlDispatchOutcome::Continue)
            }
            SignedMutationKind::InviteLinkRedemption => {
                self.apply_invite_link_redemption_entry(ctx, peer_map, pass)
                    .await?;
                Ok(ControlDispatchOutcome::Continue)
            }
            SignedMutationKind::JoinRequestApprove => {
                self.apply_join_request_approve_entry(ctx, peer_map, pass)
                    .await?;
                Ok(ControlDispatchOutcome::Continue)
            }
            _ => {
                self.apply_generic_signed_control_entry(ctx, kind, peer_map, pass)
                    .await
            }
        }
    }

    async fn apply_invite_link_mutation_entry(
        &self,
        ctx: &ControlEntryContext<'_>,
        kind: SignedMutationKind,
        peer_map: &BTreeMap<String, Vec<(String, Vec<u8>)>>,
        pass: &mut EntryPass,
    ) -> Result<(), MLSError> {
        let cid = ctx.convo.conversation_id.as_str();
        let db = self.require_db_mls()?;
        let actor_did = ctx
            .signed_req
            .pointer("/body/actorDid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let actor_dev = ctx
            .signed_req
            .pointer("/body/actorDeviceId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let key = self.control_signer_key(
            cid,
            Some(actor_did),
            Some(actor_dev),
            peer_map,
            ctx.session.canonical_dev_id,
            ctx.session.signer,
        )?;
        let (verified, request_digest) =
            chat_wire::verify_signed_mutation_body_and_digest(ctx.signed_req, kind, &key)?;
        if verified["conversationId"].as_str() != Some(cid) {
            return Err(MLSError::Cryptography(
                "invite link entry conversationId mismatch".into(),
            ));
        }
        self.verify_control_entry_receipt(
            ctx.session.session_token,
            &ctx.convo.sequencer_did,
            cid,
            ctx.entry,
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
                ctx.entry_seq,
                &verified["prior"],
                &next,
                actor_did,
                actor_did == self.account_did && actor_dev == ctx.session.canonical_dev_id,
            )? {
                let mut table = stored_invite_links(tx, cid)?;
                match kind {
                    SignedMutationKind::InviteLinkCreate => {
                        let link = VerifiedActiveInviteLink::from_create_body(
                            &verified,
                            ctx.entry_seq.max(0) as u64,
                        )?;
                        let link_id = link.invite_link_id.clone();
                        let replace_id =
                            verified.get("replaceInviteLinkId").and_then(Value::as_str);
                        let created_ts = invite_link::invite_entry_received_at(ctx.entry)?;
                        table.apply_link_created_at(link, replace_id, Some(created_ts))?;
                        if let Some(old_id) = replace_id {
                            forget_local_invite_secret(tx, old_id, ctx.ts)?;
                        }
                        if actor_did == self.account_did
                            && actor_dev == ctx.session.canonical_dev_id
                            && tx
                                .get_account_meta(&invite_link::local_invite_link_secret_key(
                                    &link_id,
                                ))?
                                .is_some()
                        {
                            queue_invite_secret_upload(tx, &link_id, ctx.ts)?;
                            clear_staged_invite_create(tx, cid, &link_id)?;
                        }
                    }
                    SignedMutationKind::InviteLinkRevoke => {
                        let link_id = verified["inviteLinkId"].as_str().ok_or_else(|| {
                            MLSError::Cryptography(
                                "inviteLinkRevokeBody missing inviteLinkId".into(),
                            )
                        })?;
                        table.apply_link_revoked(link_id);
                        forget_local_invite_secret(tx, link_id, ctx.ts)?;
                    }
                    _ => unreachable!(),
                }
                store_invite_links(tx, cid, &table, ctx.ts)?;
                tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, ctx.ts)?;
            }
            c.last_seq = c.last_seq.max(ctx.entry_seq);
            c.updated_at_ms = ctx.ts;
            tx.upsert_conversation(&c)
        })?;
        pass.max_seq = pass.max_seq.max(ctx.entry_seq);
        pass.applied = pass.applied.saturating_add(1);
        Ok(())
    }

    async fn apply_invite_link_redemption_entry(
        &self,
        ctx: &ControlEntryContext<'_>,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
        pass: &mut EntryPass,
    ) -> Result<(), MLSError> {
        let cid = ctx.convo.conversation_id.as_str();
        let db = self.require_db_mls()?;
        let actor_did = ctx
            .signed_req
            .pointer("/body/actorDid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let actor_dev = ctx
            .signed_req
            .pointer("/body/actorDeviceId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let key = self
            .pds_device_key(ctx.session.session_token, peer_map, actor_did, actor_dev)
            .await?;
        let (verified, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            ctx.signed_req,
            SignedMutationKind::InviteLinkRedemption,
            &key,
        )?;
        self.verify_control_entry_receipt(
            ctx.session.session_token,
            &ctx.convo.sequencer_did,
            cid,
            ctx.entry,
            &verified,
            &request_digest,
        )
        .await?;
        let entry_next = chat_wire::canonicalize_wire_coordinate(
            ctx.entry.get("next").ok_or_else(|| {
                MLSError::Cryptography("inviteLinkRedemptionEntry missing next coordinates".into())
            })?,
            Some(cid),
        )?;
        let local_coords = self.local_coordinates(cid)?;
        let is_own = actor_did == self.account_did && actor_dev == ctx.session.canonical_dev_id;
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
        let received_at = invite_link::invite_entry_received_at(ctx.entry)?;
        let next_gen = entry_next["generation"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("inviteLinkRedemptionEntry missing next.generation".into())
        })?;
        let next_str = serde_json::to_string(&entry_next)?;
        let recovery = ctx.entry.get("recovery").ok_or_else(|| {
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
                    &ctx.convo.sequencer_did,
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
                    ctx.entry_seq.max(0) as u64,
                )?;
                table.apply_verified_redemption(
                    invite_link_id,
                    expected_mode,
                    actor_did,
                    received_at,
                    Some(auth),
                )?;
                store_invite_links(tx, cid, &table, ctx.ts)?;
                tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, ctx.ts)?;
                apply_verified_invite_admission(tx, cid, actor_did, ctx.entry_seq, ctx.ts)?;
            }
            c.last_seq = c.last_seq.max(ctx.entry_seq);
            c.updated_at_ms = ctx.ts;
            tx.upsert_conversation(&c)
        })?;
        pass.max_seq = pass.max_seq.max(ctx.entry_seq);
        pass.applied = pass.applied.saturating_add(1);
        Ok(())
    }

    async fn apply_join_request_approve_entry(
        &self,
        ctx: &ControlEntryContext<'_>,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
        pass: &mut EntryPass,
    ) -> Result<(), MLSError> {
        let cid = ctx.convo.conversation_id.as_str();
        let db = self.require_db_mls()?;
        let actor_did = ctx
            .signed_req
            .pointer("/body/actorDid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let actor_dev = ctx
            .signed_req
            .pointer("/body/actorDeviceId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let admin_key = self.control_signer_key(
            cid,
            Some(actor_did),
            Some(actor_dev),
            peer_map,
            ctx.session.canonical_dev_id,
            ctx.session.signer,
        )?;
        let (verified_approve, approve_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            ctx.signed_req,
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
            ctx.session.session_token,
            &ctx.convo.sequencer_did,
            cid,
            ctx.entry,
            &verified_approve,
            &approve_digest,
        )
        .await?;
        let next = chat_wire::verify_state_version_step(&verified_approve, cid)?;
        let redemption_req = ctx.entry.get("redemptionRequest").ok_or_else(|| {
            MLSError::Cryptography(
                "O8: joinRequestApprovedEntry missing embedded redemptionRequest".into(),
            )
        })?;
        let req_did = redemption_req
            .pointer("/body/actorDid")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MLSError::Cryptography(
                    "O8: joinRequestApprovedEntry redemptionRequest missing actorDid".into(),
                )
            })?;
        let req_dev = redemption_req
            .pointer("/body/actorDeviceId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MLSError::Cryptography(
                    "O8: joinRequestApprovedEntry redemptionRequest missing actorDeviceId".into(),
                )
            })?;
        let req_key = self
            .pds_device_key(ctx.session.session_token, peer_map, req_did, req_dev)
            .await?;
        let (verified_redemption, redemption_digest) =
            chat_wire::verify_signed_mutation_body_and_digest(
                redemption_req,
                SignedMutationKind::InviteLinkRedemption,
                &req_key,
            )?;
        let committed_digest =
            chat_wire::json_bytes(verified_approve.get("joinRequestDigest").ok_or_else(|| {
                MLSError::Cryptography("joinRequestApproveBody missing joinRequestDigest".into())
            })?)?;
        if committed_digest.as_slice() != redemption_digest {
            return Err(MLSError::Cryptography(
                "O8: joinRequestApprovedEntry joinRequestDigest mismatch".into(),
            ));
        }
        let received_at = invite_link::invite_entry_received_at(ctx.entry)?;
        let next_gen = next["generation"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("joinRequestApprovedEntry missing next.generation".into())
        })?;
        let join_request_id = verified_approve["joinRequestId"].as_str().ok_or_else(|| {
            MLSError::Cryptography("joinRequestApproveBody missing joinRequestId".into())
        })?;
        let invite_link_id = verified_redemption["inviteLinkId"]
            .as_str()
            .ok_or_else(|| {
                MLSError::Cryptography("redemptionRequest missing inviteLinkId".into())
            })?;
        let recovery_opt = ctx.entry.get("recovery").filter(|v| !v.is_null());
        let next_str = serde_json::to_string(&next)?;
        db.write_tx(|tx| {
            let Some(mut c) = tx.get_conversation(cid)? else {
                return Ok(());
            };
            if invite_sync_entry_steps(
                tx,
                &c,
                ctx.entry_seq,
                &verified_approve["prior"],
                &next,
                actor_did,
                actor_did == self.account_did && actor_dev == ctx.session.canonical_dev_id,
            )? {
                let mut table = stored_invite_links(tx, cid)?;
                let link = table.active.get(invite_link_id).ok_or_else(|| {
                    MLSError::Cryptography(format!(
                        "O8: invite link {invite_link_id} is not active in local verified state"
                    ))
                })?;
                let kp_ref = invite_link::verify_redemption_proof_against_link(
                    cid,
                    &ctx.convo.sequencer_did,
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
                            ctx.entry_seq.max(0) as u64,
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
                store_invite_links(tx, cid, &table, ctx.ts)?;
                tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, ctx.ts)?;
                apply_verified_invite_admission(tx, cid, req_did, ctx.entry_seq, ctx.ts)?;
            }
            c.last_seq = c.last_seq.max(ctx.entry_seq);
            c.updated_at_ms = ctx.ts;
            tx.upsert_conversation(&c)
        })?;
        pass.max_seq = pass.max_seq.max(ctx.entry_seq);
        pass.applied = pass.applied.saturating_add(1);
        Ok(())
    }

    async fn apply_generic_signed_control_entry(
        &self,
        ctx: &ControlEntryContext<'_>,
        kind: SignedMutationKind,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
        pass: &mut EntryPass,
    ) -> Result<ControlDispatchOutcome, MLSError> {
        let cid = ctx.convo.conversation_id.as_str();
        let db = self.require_db_mls()?;
        let (verified, next, invitation_seq) = self
            .verify_control_entry(ctx.sync_pass, kind, ctx.entry, peer_map)
            .await?;
        let local = self.local_coordinates(cid)?;
        if let (SignedMutationKind::ConversationClose, Some(retired)) = (kind, &next) {
            // A close retires this device's current coordinate, never one it already left.
            chat_wire::steps_from_local(&verified["prior"], retired, local.as_ref(), false, cid)?;
            self.apply_terminal_close(cid, Some(retired), Some(ctx.entry_seq))?;
            pass.was_closed = true;
            pass.max_seq = pass.max_seq.max(ctx.entry_seq);
            pass.applied = pass.applied.saturating_add(1);
            return Ok(ControlDispatchOutcome::BreakPass);
        }
        if kind == SignedMutationKind::ResetActivation {
            self.pds_device_key_cache.borrow_mut().clear();
            self.apply_reset_activation(
                cid,
                &verified,
                ctx.entry_seq,
                ctx.session.canonical_dev_id,
            )?;
            pass.was_retired = true;
            pass.max_seq = pass.max_seq.max(ctx.entry_seq);
            pass.applied = pass.applied.saturating_add(1);
            return Ok(ControlDispatchOutcome::BreakPass);
        }
        let actor = verified["actorDid"].as_str().unwrap_or_default();
        let steps = match &next {
            Some(next) => chat_wire::steps_from_local(
                &verified["prior"],
                next,
                local.as_ref(),
                actor == self.account_did
                    && verified["actorDeviceId"] == ctx.session.canonical_dev_id,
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
        let (verified_leave_record, cancel_leave_key) =
            prepare_leave_request_meta(cid, kind, &verified, actor, ctx.entry_seq, ctx.entry)?;
        db.write_tx(|tx| {
            let mut c = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            if let Some((ref key, ref record)) = verified_leave_record {
                tx.put_account_meta(key, &serde_json::to_string(record)?, ctx.ts)?;
            }
            if let Some(ref key) = cancel_leave_key {
                if let Some(raw) = tx.get_account_meta(key)? {
                    let mut record: crate::security_policy::VerifiedLeaveRequestRecord =
                        serde_json::from_str(&raw)?;
                    if record.requester_did != actor || ctx.entry_seq <= record.seq {
                        return Err(MLSError::Cryptography(
                            "LeaveCancellation does not match requester or sequence of LeaveRequest"
                                .into(),
                        ));
                    }
                    record.cancelled = true;
                    tx.put_account_meta(key, &serde_json::to_string(&record)?, ctx.ts)?;
                }
            }
            if kind == SignedMutationKind::SetWorkspaceBinding && steps {
                apply_verified_workspace_binding(tx, cid, &verified, ctx.entry_seq, ctx.ts)?;
            }
            if kind == SignedMutationKind::MetadataTransition && steps {
                apply_verified_metadata_snapshot(
                    tx,
                    &mut c,
                    cid,
                    actor,
                    ctx.entry_seq,
                    &verified["metadataSnapshot"],
                    ctx.ts,
                )?;
            }
            if let Some(next) = next.as_ref().filter(|_| steps) {
                tx.put_account_meta(
                    &format!("conversation_coords:{cid}"),
                    &next.to_string(),
                    ctx.ts,
                )?;
                apply_verified_roster_effects(tx, cid, kind, &verified, ctx.ts)?;
                if let Some(updated_roster) = stored_roster(tx, cid)? {
                    let is_channel = tx
                        .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                        .is_some_and(|kind| kind == "channel");
                    if is_channel
                        || tx
                            .get_account_meta(&catbird_mls::workspaces::channel_role_timeline_key(
                                cid,
                            ))?
                            .is_some()
                    {
                        record_roster_roles_in_timeline(
                            tx,
                            cid,
                            ctx.entry_seq,
                            &updated_roster,
                            ctx.ts,
                        )?;
                    }
                }
                let removed_dids = chat_wire::removed_participants(kind, &verified);
                if kind == SignedMutationKind::PolicyTransition {
                    record_invite_link_removals(tx, cid, &removed_dids, ctx.entry_seq, ctx.ts)?;
                    record_removed_dids_in_timeline(tx, cid, ctx.entry_seq, &removed_dids, ctx.ts)?;
                } else if kind == SignedMutationKind::ZeroLeafLeave {
                    purge_pending_join_adds_for_dids(tx, cid, &removed_dids, ctx.ts)?;
                    record_removed_dids_in_timeline(tx, cid, ctx.entry_seq, &removed_dids, ctx.ts)?;
                }
            }
            for did in &invitations_closed {
                tx.put_account_meta(
                    &chat_wire::invitation_closed_key(cid, did),
                    &ctx.entry_seq.to_string(),
                    ctx.ts,
                )?;
            }
            if is_acceptance {
                let key = chat_wire::leaf_recovery_authorization_key(cid);
                match &authorization {
                    Some(authorization) => tx.put_account_meta(&key, authorization, ctx.ts)?,
                    None => tx.delete_account_meta(&key)?,
                }
            }
            c.last_seq = c.last_seq.max(ctx.entry_seq);
            c.updated_at_ms = ctx.ts;
            tx.upsert_conversation(&c)
        })?;
        pass.max_seq = pass.max_seq.max(ctx.entry_seq);
        pass.applied = pass.applied.saturating_add(1);
        Ok(ControlDispatchOutcome::Continue)
    }
}

type PreparedLeaveMeta = (
    Option<(String, crate::security_policy::VerifiedLeaveRequestRecord)>,
    Option<String>,
);

fn prepare_leave_request_meta(
    cid: &str,
    kind: SignedMutationKind,
    verified: &Value,
    actor: &str,
    entry_seq: i64,
    entry: &Value,
) -> Result<PreparedLeaveMeta, MLSError> {
    let verified_leave_record = if kind == SignedMutationKind::LeaveRequest {
        let leave_req_id = verified["leaveRequestId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| MLSError::Cryptography("LeaveRequest missing leaveRequestId".into()))?;
        let canon_prior = chat_wire::canonicalize_wire_coordinate(&verified["prior"], Some(cid))?;
        Some((
            crate::security_policy::verified_leave_request_key(cid, leave_req_id),
            crate::security_policy::VerifiedLeaveRequestRecord {
                conversation_id: cid.to_owned(),
                leave_request_id: leave_req_id.to_owned(),
                requester_did: actor.to_owned(),
                prior: canon_prior,
                seq: entry_seq,
                cancelled: false,
                issued_at_ms: entry["sequencerReceipt"]["issuedAtMs"].as_i64(),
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
    Ok((verified_leave_record, cancel_leave_key))
}

fn apply_verified_metadata_snapshot(
    tx: &impl WasmSqlBackend,
    convo: &mut ConversationRow,
    cid: &str,
    actor: &str,
    entry_seq: i64,
    snapshot: &Value,
    ts: i64,
) -> Result<(), MLSError> {
    let allow_backup_loosen = crate::security_policy::metadata_transition_may_loosen_history_backup(
        stored_roster(tx, cid)?.as_ref(),
        actor,
    );
    let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
    if let Some(mut group) =
        MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
            .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
    {
        if let Some((m_epoch, m_ver, meta)) =
            chat_wire::try_decrypt_group_metadata_snapshot(&mut group, &provider, snapshot)
        {
            let prior_binding = tx
                .get_group_metadata(cid)?
                .as_ref()
                .map(chat_wire::group_metadata_v1_from_row)
                .and_then(|prior| prior.workspace_binding);
            catbird_mls::metadata::validate_workspace_binding_transition(
                prior_binding.as_ref(),
                meta.workspace_binding.as_ref(),
                chat_wire::metadata_snapshot_role_at_origin(snapshot).unwrap_or_default(),
            )?;
            let row = chat_wire::group_metadata_row_from_v1(cid, m_ver, m_epoch, &meta, ts)?;
            convo.title = row.title.clone();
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
                record_post_policy_in_timeline(tx, cid, entry_seq, binding.post_policy, ts)?;
            }
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{cid}"),
                &snapshot.to_string(),
                ts,
            )?;
        }
    }
    Ok(())
}

/// Adopt an admin's verified `setWorkspaceBinding`: the binding must be a permitted transition
/// from the one this device holds.
fn apply_verified_workspace_binding(
    tx: &impl WasmSqlBackend,
    cid: &str,
    verified: &Value,
    entry_seq: i64,
    ts: i64,
) -> Result<(), MLSError> {
    use catbird_mls::workspaces::{
        channel_od1c_enabled_meta_key, channel_workspace_binding_meta_key,
    };
    let binding: catbird_mls::metadata::WorkspaceBinding =
        serde_json::from_value(verified["workspaceBinding"].clone()).map_err(|e| {
            MLSError::Cryptography(format!(
                "setWorkspaceBindingEntry invalid workspaceBinding: {e}"
            ))
        })?;
    let prior_binding = super::stored_workspace_binding(tx, cid)?;
    // The delivery service's body cannot express a rolling history window.
    let binding = binding.with_rolling_days_from(prior_binding.as_ref());
    catbird_mls::metadata::validate_workspace_binding_transition(
        prior_binding.as_ref(),
        Some(&binding),
        "admin",
    )?;
    tx.put_account_meta(
        &channel_workspace_binding_meta_key(cid),
        &serde_json::to_string(&binding)?,
        ts,
    )?;
    tx.put_account_meta(&channel_od1c_enabled_meta_key(cid), "true", ts)?;
    record_post_policy_in_timeline(tx, cid, entry_seq, binding.post_policy, ts)
}

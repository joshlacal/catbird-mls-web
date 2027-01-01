//! A channel may also have private invitations. Only the link published in
//! this channel's verified Space record may change its join access.
use super::*;
use crate::wasm_client_invite_links::secret_matches_verified_link;
use crate::wasm_client_sync::stored_invite_links;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use catbird_mls::client::channel_scaling::channel_invite_auto_rotate_key;
use catbird_mls::client::invite_link::{
    local_invite_link_secret_key, AdminInviteLinkSecretRecord, VerifiedActiveInviteLink,
};
use catbird_mls::client::{CreateInviteLinkInput, InviteLinkInfo};

#[derive(Serialize, Deserialize, Eq, PartialEq)]
struct Publication {
    previous: String,
    replacement: String,
}

struct ChannelTarget {
    host_origin: String,
    host_did: String,
    binding: WorkspaceBinding,
    record: ChannelRecord,
    // Keep the original fields for clients that understand newer channel data.
    raw_record: Vec<u8>,
}

fn published_link(record: &ChannelRecord) -> Option<&str> {
    match record.join_access.as_ref()? {
        ChannelJoinAccessRecord::InviteLinkAccess { invite_link_id, .. } => Some(invite_link_id),
        ChannelJoinAccessRecord::DelegationAccess { .. } => None,
    }
}

fn replacement_input(
    cid: &str,
    link: VerifiedActiveInviteLink,
) -> Result<CreateInviteLinkInput, MLSError> {
    Ok(CreateInviteLinkInput {
        conversation_id: cid.to_owned(),
        mode: link.mode.into(),
        allowed_dids: link.allowed_dids,
        max_uses: link
            .max_uses
            .map(u32::try_from)
            .transpose()
            .map_err(|_| MLSError::InvalidState("channel invite maxUses is out of range".into()))?,
        expires_at: link.expires_at,
        replace_invite_link_id: Some(link.invite_link_id),
        preview_title: None,
        preview_description: None,
        inviter_handle: None,
    })
}

impl WasmMlsClient {
    fn pending_publication(&self, cid: &str) -> Result<Option<Publication>, MLSError> {
        let raw = self
            .require_db_mls()?
            .backend()
            .get_account_meta(&channel_invite_auto_rotate_key(cid))?;
        Ok(raw.map(|value| serde_json::from_str(&value)).transpose()?)
    }

    pub(crate) fn stage_channel_invite_publication(
        &self,
        cid: &str,
        previous: &str,
        replacement: &str,
    ) -> Result<(), MLSError> {
        let pair = Publication {
            previous: previous.to_owned(),
            replacement: replacement.to_owned(),
        };
        let key = channel_invite_auto_rotate_key(cid);
        self.require_db_mls()?.write_tx(|tx| {
            if let Some(raw) = tx.get_account_meta(&key)? {
                let pending: Publication = serde_json::from_str(&raw)?;
                if pending != pair
                    && (pending.previous != previous
                        || !stored_invite_links(tx, cid)?.active.contains_key(previous))
                {
                    return Err(MLSError::InvalidState(
                        "channel invitation publication still pending".into(),
                    ));
                }
            }
            tx.put_account_meta(&key, &serde_json::to_string(&pair)?, now_ms())
        })
    }

    fn clear_publication(&self, cid: &str, pair: &Publication) -> Result<(), MLSError> {
        let key = channel_invite_auto_rotate_key(cid);
        self.require_db_mls()?.write_tx(|tx| {
            if tx.get_account_meta(&key)?.as_deref() == Some(serde_json::to_string(pair)?.as_str())
            {
                tx.delete_account_meta(&key)?;
            }
            Ok(())
        })
    }

    async fn channel_publication_target(&self, cid: &str) -> Result<ChannelTarget, MLSError> {
        let (binding, role, seq) = self.load_channel_binding_and_sequencer(cid)?;
        let binding = binding.ok_or_else(|| {
            MLSError::InvalidState("UnverifiedWorkspaceBinding: missing channel binding".into())
        })?;
        let (host_origin, host_did) = match self.load_workspace_host_hint(&binding.group_did)? {
            Some(pair) => pair,
            None => {
                let host = self.ws_resolve_group_host(&binding.group_did).await?;
                (host.host_origin, host.host_did)
            }
        };
        let mut matches = self
            .ws_list_space_records(
                &host_origin,
                &host_did,
                &binding.group_did,
                &binding.channel_space_uri,
                Some(CHANNEL_COLLECTION),
            )
            .await?
            .into_iter()
            .filter(|entry| {
                entry_authored_by_group(entry, &binding.group_did)
                    && extract_rkey_from_at_uri(&entry.uri) == Some(binding.channel_rkey.as_str())
            });
        let entry = matches
            .next()
            .ok_or_else(|| MLSError::InvalidState("channel Space record is missing".into()))?;
        if matches.next().is_some() {
            return Err(MLSError::InvalidState(
                "ambiguous channel Space record".into(),
            ));
        }
        let raw_record = petrel_core::to_json(&entry.value)
            .map_err(|e| MLSError::Internal(format!("encode channel JSON: {e}")))?;
        let record: ChannelRecord = serde_json::from_slice(&raw_record)
            .map_err(|e| MLSError::InvalidState(format!("decode channel record: {e}")))?;
        let status = verify_two_way_workspace_binding(
            cid,
            &seq,
            Some(&binding),
            role.as_deref(),
            WorkspaceSpaceRecordObservation::Found {
                group_did: &binding.group_did,
                channel_space_uri: &binding.channel_space_uri,
                channel_rkey: &binding.channel_rkey,
                record_conversation_id: &record.conversation_id,
                record_sequencer_did: &record.sequencer_did,
            },
        );
        if status != WorkspaceBindingStatus::Verified {
            return Err(MLSError::NotAuthorized {
                reason: "UnverifiedWorkspaceBinding: channel invitation".into(),
            });
        }
        Ok(ChannelTarget {
            host_origin,
            host_did,
            binding,
            record,
            raw_record,
        })
    }

    /// Only a verified replacement can supply the new access. The journal
    /// contains IDs alone. The existing local record remains the single source
    /// of the secret across reloads and failed Space writes.
    ///
    /// Returns `false` when there is nothing left to publish. That includes a
    /// pair that can no longer be published: a verified creation swaps the two
    /// links in one step, so while it is still on its way the previous link is
    /// active. With neither link active the replacement was itself revoked,
    /// replaced or used up, or the previous link was revoked first and the
    /// delivery service refuses to replace it.
    fn apply_channel_replacement(
        &self,
        record: &mut ChannelRecord,
        pair: &Publication,
    ) -> Result<bool, MLSError> {
        if published_link(record) != Some(pair.previous.as_str()) {
            // Another writer has already published this or a newer link, or
            // changed the channel to delegation. Never overwrite that decision.
            return Ok(false);
        }
        let cid = &record.conversation_id;
        if self.is_od1c_enforcement_enabled_impl()? || self.is_channel_od1c_enabled_impl(cid)? {
            return Ok(
                catbird_mls::workspaces::strip_static_invite_secret_from_channel_record(
                    record, true,
                ),
            );
        }
        let db = self.require_db_mls()?;
        let links = stored_invite_links(db.backend(), cid)?;
        if !links.active.contains_key(&pair.previous)
            && !links.active.contains_key(&pair.replacement)
        {
            return Ok(false);
        }
        let link = links
            .active
            .get(&pair.replacement)
            .filter(|_| !links.active.contains_key(&pair.previous))
            .ok_or_else(|| {
                MLSError::InvalidState("awaiting verified channel invite replacement".into())
            })?;
        let raw = db
            .backend()
            .get_account_meta(&local_invite_link_secret_key(&pair.replacement))?
            .ok_or_else(|| {
                MLSError::InvalidState("channel invitation is unavailable locally".into())
            })?;
        let secret: AdminInviteLinkSecretRecord = serde_json::from_str(&raw)?;
        if secret.sequencer_did != record.sequencer_did
            || !secret_matches_verified_link(&secret, cid, link)
        {
            return Err(MLSError::InvalidState(
                "channel invitation does not match verified replacement".into(),
            ));
        }
        record.join_access = Some(ChannelJoinAccessRecord::InviteLinkAccess {
            invite_link_id: pair.replacement.clone(),
            invite_secret: Some(URL_SAFE_NO_PAD.encode(secret.invite_secret_bytes()?)),
            mode: Some(link.mode.as_wire_str().to_owned()),
        });
        Ok(true)
    }

    /// A publication can outlive the role that started it. Read both current
    /// rosters before each Space write, so that an account that was demoted or
    /// removed since then cannot finish it. The journal stays in place for an
    /// account that gets its role back.
    async fn require_current_channel_manager(
        &self,
        target: &ChannelTarget,
    ) -> Result<(), MLSError> {
        self.require_active_group_for_invite_admin(&target.record.conversation_id)?;
        let group_did = &target.binding.group_did;
        let member = self
            .ws_list_members(&target.host_origin, &target.host_did, group_did)
            .await?
            .into_iter()
            .find(|member| member.actor.did.as_str() == self.account_did);
        let definitions = self
            .ws_fetch_group_role_definitions(&target.host_origin, &target.host_did, group_did)
            .await?;
        let manages = member.is_some_and(|member| {
            let roles: Vec<String> = member.roles.into_iter().map(|role| role.role).collect();
            map_atgrp_roles_to_mls_role(&roles, &definitions) != MemberRole::Member
        });
        if !manages {
            return Err(MLSError::NotAuthorized {
                reason: "only a current workspace admin or moderator may publish a channel \
                         invitation"
                    .into(),
            });
        }
        Ok(())
    }

    async fn finish_channel_publication(
        &self,
        target: &mut ChannelTarget,
        pair: &Publication,
    ) -> Result<bool, MLSError> {
        // Avoid requesting a grant for a revoked or superseded replacement.
        // The record is read again after the network calls below.
        if !self.apply_channel_replacement(&mut target.record, pair)? {
            self.clear_publication(&target.record.conversation_id, pair)?;
            return Ok(false);
        }
        self.require_current_channel_manager(target).await?;
        let grant = self
            .ws_get_group_auth(
                &target.host_origin,
                &target.host_did,
                &target.binding.group_did,
                &target.binding.channel_space_uri,
            )
            .await?;
        // Creating the link and obtaining a grant both yield to other editors.
        // Refresh after both, then change only the access field. Space putRecord
        // has no conditional-write parameter, so this cannot exclude a later edit.
        let latest = self
            .channel_publication_target(&target.record.conversation_id)
            .await?;
        if latest.host_origin != target.host_origin
            || latest.host_did != target.host_did
            || latest.binding != target.binding
            || self
                .pending_publication(&latest.record.conversation_id)?
                .as_ref()
                != Some(pair)
        {
            return Err(MLSError::InvalidState(
                "channel invitation publication changed while awaiting grant".into(),
            ));
        }
        *target = latest;
        // The local roster can change while awaiting either host response.
        self.require_active_group_for_invite_admin(&target.record.conversation_id)?;
        let changed = self.apply_channel_replacement(&mut target.record, pair)?;
        if changed {
            let mut value: Value = serde_json::from_slice(&target.raw_record)?;
            value["joinAccess"] = serde_json::to_value(&target.record.join_access)?;
            self.ws_put_space_record_as_group(
                &grant,
                &target.binding.channel_space_uri,
                CHANNEL_COLLECTION,
                &target.binding.channel_rkey,
                &value,
            )
            .await?;
        }
        self.clear_publication(&target.record.conversation_id, pair)?;
        Ok(changed)
    }

    /// Offer a repair only for an existing replacement. Checking drift must
    /// never create links or modify the Space. Both rosters must still allow
    /// this account to manage the channel.
    pub(super) fn channel_publication_needs_repair(
        &self,
        report: &WorkspaceDriftReport,
        snapshot: &WorkspaceMembersSnapshot,
        roster: &BTreeMap<String, MemberRole>,
    ) -> Result<bool, MLSError> {
        if report.binding_status != WorkspaceBindingStatus::Verified
            || !matches!(
                roster.get(&self.account_did),
                Some(MemberRole::Admin | MemberRole::Moderator)
            )
            || report.members_to_remove.contains(&self.account_did)
        {
            return Ok(false);
        }
        let Some(roles) = snapshot.members.get(&self.account_did) else {
            return Ok(false);
        };
        if map_atgrp_roles_to_mls_role(roles, &snapshot.role_definitions) == MemberRole::Member {
            return Ok(false);
        }
        let cid = &report.conversation_id;
        let Some(pair) = self.pending_publication(cid)? else {
            return Ok(false);
        };
        let links = stored_invite_links(self.require_db_mls()?.backend(), cid)?;
        Ok(!links.active.contains_key(&pair.previous)
            && links.active.contains_key(&pair.replacement))
    }

    /// The delivery service already rotated the link. Use the explicit Reconcile
    /// action to finish only the missing Space publication, even after a restart.
    pub(super) async fn resume_channel_publication(
        &self,
        cid: &str,
    ) -> Result<(Option<String>, bool), MLSError> {
        let Some(pair) = self.pending_publication(cid)? else {
            return Ok((None, false));
        };
        let mut target = self.channel_publication_target(cid).await?;
        let changed = self.finish_channel_publication(&mut target, &pair).await?;
        let published = published_link(&target.record)
            .filter(|_| changed)
            .map(str::to_owned);
        Ok((published, changed))
    }

    pub(crate) async fn rotate_denied_channel_links(
        &self,
        cid: &str,
    ) -> Result<Vec<InviteLinkInfo>, MLSError> {
        let links = stored_invite_links(self.require_db_mls()?.backend(), cid)?;
        let pending = self.pending_publication(cid)?;
        let due = links.links_needing_denial_auto_rotation();
        if due.is_empty() && pending.is_none() {
            return Ok(Vec::new());
        }
        let mut target = self.channel_publication_target(cid).await?;
        if let Some(pair) = pending {
            // If the original is still active, retry its staged create below.
            // After a successful create the denial count is zero, but a Space
            // publication can still be outstanding.
            if !links.active.contains_key(&pair.previous)
                || published_link(&target.record) != Some(&pair.previous)
            {
                self.finish_channel_publication(&mut target, &pair).await?;
            }
        }
        let mut rotated = Vec::with_capacity(due.len());
        for link in due {
            let publish = published_link(&target.record) == Some(link.invite_link_id.as_str());
            let (info, _) = self
                .create_invite_link_internal(replacement_input(cid, link)?, publish)
                .await?;
            if publish {
                // Re-read after the network round trip so that other edits to
                // the channel are preserved. Do not rotate twice on a retry.
                target = self.channel_publication_target(cid).await?;
                if let Some(pair) = self.pending_publication(cid)? {
                    self.finish_channel_publication(&mut target, &pair).await?;
                }
            }
            rotated.push(info);
        }
        Ok(rotated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasm_client_sync::store_invite_links;
    use catbird_mls::client::invite_link::{
        derive_invite_link_keys, InviteLinkMode, VerifiedInviteLinkTable,
    };
    use wasm_bindgen_test::wasm_bindgen_test;

    const CID: &str = "11111111-2222-4333-8444-555555555555";
    const OLD: &str = "00000000-0000-4000-8000-000000000002";
    const NEW: &str = "00000000-0000-4000-8000-000000000003";
    const DS: &str = "did:web:chat.catbird.blue";

    fn record() -> ChannelRecord {
        ChannelRecord {
            record_type: CHANNEL_COLLECTION.to_owned(),
            channel_mode: "mls".into(),
            conversation_id: CID.into(),
            sequencer_did: DS.into(),
            category_rkey: None,
            name: "General".into(),
            topic: Some("Updated by another editor".into()),
            order: 12,
            history_visibility: ChannelHistoryVisibilityRecord::FromJoin {},
            post_policy: ChannelPostPolicy::AllMembers,
            join_access: Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id: OLD.into(),
                invite_secret: Some("old".into()),
                mode: Some("approvalRequired".into()),
            }),
            archived: None,
            created_at: "2026-12-31T00:00:00.000Z".into(),
        }
    }

    fn verified() -> VerifiedActiveInviteLink {
        VerifiedActiveInviteLink {
            invite_link_id: NEW.into(),
            invite_public_key: derive_invite_link_keys(&[7; 32]).public_key,
            mode: InviteLinkMode::ApprovalRequired,
            allowed_dids: Some(vec!["did:web:invitee.example".into()]),
            max_uses: Some(12),
            use_count: 0,
            expires_at: Some("2030-12-31T00:00:00.000Z".into()),
            created_seq: 3,
            denied_did_hashes_after_created_seq: vec![],
        }
    }

    fn staged() -> (WasmMlsClient, Publication) {
        let client = super::super::tests::test_client();
        client
            .stage_channel_invite_publication(CID, OLD, NEW)
            .unwrap();
        let pair = client.pending_publication(CID).unwrap().unwrap();
        assert_eq!((&*pair.previous, &*pair.replacement), (OLD, NEW));
        (client, pair)
    }

    fn store_active_links(client: &WasmMlsClient, ids: &[&str]) {
        let mut links = VerifiedInviteLinkTable::default();
        for id in ids {
            let mut link = verified();
            link.invite_link_id = (*id).into();
            links.active.insert((*id).into(), link);
        }
        client
            .require_db_mls()
            .unwrap()
            .write_tx(|tx| store_invite_links(tx, CID, &links, now_ms()))
            .unwrap();
    }

    #[wasm_bindgen_test]
    fn denial_rotation_preserves_link_restrictions() {
        let link = verified();
        let input = replacement_input(CID, link.clone()).unwrap();
        assert_eq!(input.replace_invite_link_id.as_deref(), Some(NEW));
        assert_eq!(input.allowed_dids, link.allowed_dids);
        assert_eq!(input.max_uses, Some(12));
        assert_eq!(input.expires_at, link.expires_at);
        assert_eq!(input.mode, InviteLinkModeDto::ApprovalRequired);
    }

    #[wasm_bindgen_test]
    async fn denial_rotation_retries_publication_with_no_new_denials() {
        let (client, pair) = staged();
        store_active_links(&client, &[OLD]);
        // A failed channel lookup leaves the journal in place. The normal
        // early return for an empty list of links must not consume it.
        assert!(client.rotate_denied_channel_links(CID).await.is_err());
        let mut channel = record();
        assert!(client
            .apply_channel_replacement(&mut channel, &pair)
            .is_err());
        store_active_links(&client, &[NEW]);
        let secret = AdminInviteLinkSecretRecord::new(
            NEW.into(),
            CID.into(),
            DS.into(),
            &[7; 32],
            channel.created_at.clone(),
        )
        .unwrap();
        client
            .require_db_mls()
            .unwrap()
            .write_tx(|tx| {
                tx.put_account_meta(
                    &local_invite_link_secret_key(NEW),
                    &serde_json::to_string(&secret)?,
                    now_ms(),
                )
            })
            .unwrap();
        let retry = client.pending_publication(CID).unwrap().unwrap();
        assert!(client
            .apply_channel_replacement(&mut channel, &retry)
            .unwrap());
        let mut expected = record();
        expected.join_access = Some(ChannelJoinAccessRecord::InviteLinkAccess {
            invite_link_id: NEW.into(),
            invite_secret: Some(URL_SAFE_NO_PAD.encode([7; 32])),
            mode: Some("approvalRequired".into()),
        });
        assert!(channel == expected);
        assert!(!client
            .apply_channel_replacement(&mut channel, &retry)
            .unwrap());
        // A late completion from an older operation may not clear our retry.
        client
            .clear_publication(
                CID,
                &Publication {
                    previous: NEW.into(),
                    replacement: OLD.into(),
                },
            )
            .unwrap();
        assert!(client.pending_publication(CID).unwrap().is_some());
        client.clear_publication(CID, &retry).unwrap();
        assert!(client.pending_publication(CID).unwrap().is_none());
        assert!(client
            .rotate_denied_channel_links(CID)
            .await
            .unwrap()
            .is_empty());
    }

    #[wasm_bindgen_test]
    fn denial_rotation_waits_for_the_creation_but_gives_up_on_a_revoked_replacement() {
        let (client, pair) = staged();
        let mut channel = record();
        // The creation has not been synchronized yet: the old link is active.
        store_active_links(&client, &[OLD]);
        assert!(client
            .apply_channel_replacement(&mut channel, &pair)
            .is_err());
        // The replacement is active, but its local secret is not there yet.
        store_active_links(&client, &[NEW]);
        assert!(client
            .apply_channel_replacement(&mut channel, &pair)
            .is_err());
        // The replacement was revoked. Nothing can ever be published for it,
        // whatever other links the channel has.
        for others in [&[][..], &["00000000-0000-4000-8000-000000000004"][..]] {
            store_active_links(&client, others);
            assert!(!client
                .apply_channel_replacement(&mut channel, &pair)
                .unwrap());
            assert!(channel == record());
        }
    }

    #[wasm_bindgen_test]
    fn denial_rotation_never_publishes_over_another_link_or_delegation() {
        let (client, pair) = staged();
        let mut channel = record();
        if let Some(ChannelJoinAccessRecord::InviteLinkAccess { invite_link_id, .. }) =
            &mut channel.join_access
        {
            *invite_link_id = "00000000-0000-4000-8000-000000000004".into();
        }
        let other = channel.clone();
        assert!(!client
            .apply_channel_replacement(&mut channel, &pair)
            .unwrap());
        assert!(channel == other);
        client.set_channel_od1c_enabled_impl(CID, true).unwrap();
        let mut channel = record();
        assert!(client
            .apply_channel_replacement(&mut channel, &pair)
            .unwrap());
        assert!(matches!(
            channel.join_access,
            Some(ChannelJoinAccessRecord::DelegationAccess {
                approval_required: Some(true)
            })
        ));
        client.set_channel_od1c_enabled_impl(CID, false).unwrap();
        assert!(!client
            .apply_channel_replacement(&mut channel, &pair)
            .unwrap());
        assert!(published_link(&channel).is_none());
    }
}

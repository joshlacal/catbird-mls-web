//! Keeps new channel messages away from people who have left the workspace.
//!
//! The delivery service does not know workspace membership, so a removed member can read new
//! channel messages until they are also removed from the encrypted group.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::rc::Rc;

use futures_util::lock::Mutex;

use super::*;

/// A clean check this recent is used as is, so a burst of messages makes one request.
const REUSABLE_MS: i64 = 30 * 1_000;
/// While the workspace host can't be reached, a clean check this recent still allows sending.
const OUTAGE_GRACE_MS: i64 = 15 * 60 * 1_000;

/// The app finds these codes in the message and shows its own wording.
const DEPARTED_MEMBER: &str =
    "ChannelHasDepartedMember: someone who left the workspace can still read this channel";
const UNCHECKED: &str =
    "ChannelMembersUnchecked: could not check who is still in this channel's workspace";

/// When each channel's member list was last found clean. An entry is held locked during a check,
/// so that messages sent together share one.
#[derive(Clone, Default)]
pub(crate) struct ChannelSendHolds(Rc<RefCell<HashMap<String, LastCleanCheck>>>);

type LastCleanCheck = Rc<Mutex<Option<i64>>>;

#[derive(Debug, PartialEq, Eq)]
enum CheckFailure {
    /// The workspace host did not answer. An earlier clean check can still count.
    Unreachable,
    /// The channel is not verifiably part of a workspace, so nothing says who may read it.
    Unverified,
}

async fn allow_send<F>(
    last_clean: &mut Option<i64>,
    now: i64,
    departed_members: impl FnOnce() -> F,
) -> Result<(), MLSError>
where
    F: Future<Output = Result<Vec<String>, CheckFailure>>,
{
    let age = last_clean.map(|at| now.saturating_sub(at));
    let is_within = |limit: i64| age.is_some_and(|age| (0..limit).contains(&age));
    if is_within(REUSABLE_MS) {
        return Ok(());
    }
    let hold = |message: &str| Err(MLSError::InvalidState(message.to_owned()));
    match departed_members().await {
        Ok(departed) if departed.is_empty() => {
            *last_clean = Some(now);
            Ok(())
        }
        Ok(_) => {
            *last_clean = None;
            hold(DEPARTED_MEMBER)
        }
        Err(CheckFailure::Unreachable) if is_within(OUTAGE_GRACE_MS) => Ok(()),
        Err(CheckFailure::Unreachable) => hold(UNCHECKED),
        Err(CheckFailure::Unverified) => {
            *last_clean = None;
            hold(UNCHECKED)
        }
    }
}

/// Only a failure to get an answer counts as an outage. A refusal or a malformed answer is not one,
/// so it gets no grace.
fn classify(error: MLSError) -> CheckFailure {
    tracing::debug!(%error, "workspace member check failed");
    let throttled = |message: &str| {
        matches!(
            crate::wasm_error::extract_http_status(message),
            Some(408 | 429)
        )
    };
    match &error {
        MLSError::Transport { .. } => CheckFailure::Unreachable,
        MLSError::InvalidState(message) if throttled(message) => CheckFailure::Unreachable,
        _ => CheckFailure::Unverified,
    }
}

impl WasmMlsClient {
    /// Fails when a message to this conversation must not be sent yet. Conversations that are not
    /// workspace channels always pass.
    pub(crate) async fn require_no_departed_members(
        &self,
        conversation_id: &str,
    ) -> Result<(), MLSError> {
        // An id that is not a UUID, or a conversation this device lacks, fails in the send itself.
        let Ok(id) = uuid::Uuid::parse_str(conversation_id.trim()) else {
            return Ok(());
        };
        let conversation_id = id.hyphenated().to_string();
        let backend = self.require_db_mls()?.backend();
        if backend.get_conversation(&conversation_id)?.is_none() {
            return Ok(());
        }
        let is_channel = backend
            .get_account_meta(&crate::security_policy::conversation_kind_key(
                &conversation_id,
            ))?
            .is_some_and(|kind| kind == "channel");
        let (binding, role_at_origin, sequencer_did) =
            self.load_channel_binding_and_sequencer(&conversation_id)?;
        if !is_channel && binding.is_none() {
            return Ok(());
        }

        let last_clean = Rc::clone(
            self.channel_send_holds
                .0
                .borrow_mut()
                .entry(conversation_id.clone())
                .or_default(),
        );
        let mut last_clean = last_clean.lock().await;
        allow_send(&mut last_clean, now_ms(), || async {
            let binding = binding.ok_or(CheckFailure::Unverified)?;
            self.departed_members_after_removal(
                &conversation_id,
                &binding,
                role_at_origin.as_deref(),
                &sequencer_did,
            )
            .await
        })
        .await
    }

    /// People still in the channel who have left the workspace, after this device removes those it
    /// may remove.
    async fn departed_members_after_removal(
        &self,
        conversation_id: &str,
        binding: &WorkspaceBinding,
        role_at_origin: Option<&str>,
        sequencer_did: &str,
    ) -> Result<Vec<String>, CheckFailure> {
        let (host_origin, host_did) = match self
            .load_workspace_host_hint(&binding.group_did)
            .map_err(classify)?
        {
            Some(host) => host,
            None => {
                let host = self
                    .ws_resolve_group_host(&binding.group_did)
                    .await
                    .map_err(classify)?;
                // Only a cache: failing to store it costs one more lookup.
                let _ = self.store_workspace_host_hint(
                    &binding.group_did,
                    &host.host_origin,
                    &host.host_did,
                );
                (host.host_origin, host.host_did)
            }
        };
        let inspect = || async {
            let snapshot = self
                .ws_fetch_workspace_snapshot(
                    &host_origin,
                    &host_did,
                    &binding.group_did,
                    std::slice::from_ref(&binding.channel_space_uri),
                )
                .await
                .map_err(classify)?;
            // Read after the request, so that a change that arrived meanwhile counts.
            let roster = self
                .active_mls_role_map(conversation_id)
                .map_err(|_| CheckFailure::Unverified)?;
            let report = GroupRosterReconciler::new()
                .diff_channel(
                    &snapshot,
                    binding,
                    role_at_origin,
                    conversation_id,
                    sequencer_did,
                    &roster,
                )
                .map_err(classify)?;
            match report.binding_status {
                WorkspaceBindingStatus::Verified => Ok((
                    report.members_to_remove,
                    roster.get(&self.account_did).copied(),
                )),
                WorkspaceBindingStatus::HostUnreachable { .. } => Err(CheckFailure::Unreachable),
                // Such a channel also reports nobody to remove, which proves nothing.
                WorkspaceBindingStatus::ChannelUnlinked
                | WorkspaceBindingStatus::UnverifiedWorkspaceBinding { .. } => {
                    Err(CheckFailure::Unverified)
                }
            }
        };

        let (departed, own_role) = inspect().await?;
        // A member list that leaves out the admin reading it is wrong, so nobody is removed on its
        // word.
        let may_remove = !departed.is_empty()
            && !departed.contains(&self.account_did)
            && matches!(own_role, Some(MemberRole::Admin | MemberRole::Moderator));
        if !may_remove {
            return Ok(departed);
        }
        if self
            .reconcile_workspace_channel(
                binding.group_did.clone(),
                host_origin.clone(),
                host_did.clone(),
                binding.channel_space_uri.clone(),
                binding.channel_rkey.clone(),
                conversation_id.to_owned(),
            )
            .await
            .is_err()
        {
            tracing::warn!(conversation_id, "removing departed channel members failed");
        }
        Ok(inspect()
            .await
            .map_or(departed, |(still_there, _)| still_there))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    const CHANNEL: &str = "11111111-2222-4333-8444-555555555555";
    const MINUTE: i64 = 60 * 1_000;

    fn code(result: Result<(), MLSError>) -> String {
        let error = result.expect_err("held");
        crate::wasm_error::WasmErrorPayload::from(&error).code
    }

    async fn check(
        last_clean: &mut Option<i64>,
        now: i64,
        outcome: Result<Vec<String>, CheckFailure>,
    ) -> Result<(), MLSError> {
        allow_send(last_clean, now, || async { outcome }).await
    }

    fn gone() -> Result<Vec<String>, CheckFailure> {
        Ok(vec!["did:plc:gone".into()])
    }

    #[wasm_bindgen_test]
    async fn a_clean_check_is_reused_briefly_then_repeated() {
        let mut last_clean = None;
        check(&mut last_clean, 0, Ok(vec![])).await.unwrap();
        check(&mut last_clean, 29_000, gone()).await.unwrap();
        assert_eq!(
            code(check(&mut last_clean, 31_000, gone()).await),
            "ChannelHasDepartedMember"
        );
        // The earlier clean check no longer covers an outage.
        assert_eq!(
            code(check(&mut last_clean, 32_000, Err(CheckFailure::Unreachable)).await),
            "ChannelMembersUnchecked"
        );
    }

    #[wasm_bindgen_test]
    async fn an_outage_is_tolerated_only_after_a_recent_clean_check() {
        let outage = || Err(CheckFailure::Unreachable);
        assert!(check(&mut None, 0, outage()).await.is_err());
        let mut last_clean = Some(0);
        check(&mut last_clean, 14 * MINUTE, outage()).await.unwrap();
        assert_eq!(last_clean, Some(0), "an outage must not renew the check");
        assert!(check(&mut last_clean, 15 * MINUTE, outage()).await.is_err());
    }

    #[wasm_bindgen_test]
    async fn an_unverified_channel_or_a_clock_moved_back_gets_no_grace() {
        let mut last_clean = Some(0);
        let unverified = Err(CheckFailure::Unverified);
        assert!(check(&mut last_clean, MINUTE, unverified).await.is_err());
        assert_eq!(last_clean, None);
        assert!(check(&mut Some(MINUTE), 0, gone()).await.is_err());
    }

    #[wasm_bindgen_test]
    fn only_a_missing_answer_counts_as_an_outage() {
        let refused = |status| classify(map_status_error("listMembers", status, b"{}"));
        for status in [408, 429, 500, 503] {
            assert_eq!(refused(status), CheckFailure::Unreachable, "{status}");
        }
        for status in [400, 401, 403, 404] {
            assert_eq!(refused(status), CheckFailure::Unverified, "{status}");
        }
        assert_eq!(
            classify(MLSError::Cryptography("host mismatch".into())),
            CheckFailure::Unverified
        );
    }

    #[wasm_bindgen_test]
    async fn only_channels_are_checked() {
        let client = super::super::tests::test_client();
        let set = |kind: &str| {
            client
                .require_db_mls()
                .unwrap()
                .write_tx(|tx| {
                    tx.upsert_conversation(&catbird_mls::storage::ConversationRow {
                        conversation_id: CHANNEL.to_owned(),
                        group_id: vec![1, 2, 3],
                        generation: 0,
                        epoch: 0,
                        last_seq: 0,
                        sequencer_did: "did:web:chat.example".to_owned(),
                        space_uri: None,
                        title: None,
                        unread_count: 0,
                        updated_at_ms: 0,
                    })?;
                    tx.put_account_meta(
                        &crate::security_policy::conversation_kind_key(CHANNEL),
                        kind,
                        0,
                    )
                })
                .unwrap();
        };
        set("group");
        client.require_no_departed_members(CHANNEL).await.unwrap();
        // A channel with no link to a workspace: nothing says who may read it.
        set("channel");
        assert_eq!(
            code(client.require_no_departed_members(CHANNEL).await),
            "ChannelMembersUnchecked"
        );
    }
}

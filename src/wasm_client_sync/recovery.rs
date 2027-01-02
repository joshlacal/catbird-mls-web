//! Pending welcome joining and leaf recovery request/fulfillment flows.

#[allow(unused_imports)]
use super::*;

pub(super) fn leaf_recovery_requests<'a>(
    state: &'a Value,
    target_request_id: Option<&str>,
) -> Vec<&'a Value> {
    let mut requests: Vec<&Value> = state["pendingLeafRecoveryRequests"]
        .as_array()
        .map(|requests| {
            requests
                .iter()
                .filter(|request| {
                    target_request_id
                        .is_none_or(|target| request["recoveryRequestId"].as_str() == Some(target))
                })
                .collect()
        })
        .unwrap_or_default();
    requests.sort_by_key(|request| request["requestedAt"].as_str());
    requests
}

pub(super) fn build_join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(catbird_mls::messaging::receive::LIVE_MLS_PADDING_SIZE)
        .max_past_epochs(5)
        .sender_ratchet_configuration(
            catbird_mls::GroupConfig::default().sender_ratchet_configuration(),
        )
        .build()
}

/// Convenience wrapper for inline-tree Welcomes.
#[cfg(test)]
pub(super) fn stage_welcome<P: OpenMlsProvider>(
    provider: &P,
    welcome: &[u8],
    operation_secs: u64,
) -> Result<(StagedWelcome, Option<Vec<u8>>), MLSError> {
    stage_welcome_with_tree(provider, welcome, None, operation_secs)
}

pub(super) fn require_browser_welcome_receipt_inputs(
    preparation_request_digest: &[u8; 32],
    published_receipt: &[u8],
    receipt_authority_did: &str,
    receipt_authority_key: &[u8],
) -> Result<(), MLSError> {
    if preparation_request_digest == &[0; 32]
        || published_receipt.is_empty()
        || receipt_authority_did.is_empty()
        || receipt_authority_key.is_empty()
    {
        return Err(MLSError::Cryptography(
            "C33 Welcome is missing verified publication receipt inputs".into(),
        ));
    }
    Ok(())
}

/// Inputs for joining a recovery Welcome (`join_recovery_welcome`).
struct RecoveryWelcomeInput<'a> {
    view: &'a Value,
    cid: &'a str,
    transition_seq: i64,
    welcome_bytes: &'a [u8],
    sequencer_did: &'a str,
    retired: Option<&'a ConversationRow>,
}

/// Inputs for verifying an optional `admissionProof` on a leaf recovery add request.
pub(crate) struct AdmissionProofCheck<'a> {
    pub(crate) authorization: &'a Value,
    pub(crate) requester_did: &'a str,
    pub(crate) requester_device_id: &'a str,
    pub(crate) requester_key: &'a [u8],
    pub(crate) group_leaves_with_keys: &'a [(String, String, [u8; 32])],
}

impl WasmMlsClient {
    /// This device's own leaf-recovery request in `cid`, which it owes (a reset retired it, or it
    /// is a new device of an active participant), from `state`: the conversation state as
    /// mls-ds presents it, active and with this account an active participant. A request still
    /// open at `state`'s coordinate is never repeated ([`chat_wire::own_leaf_recovery_open`]);
    /// otherwise this device signs one bound to that coordinate, a `replace` when `state` lists
    /// this exact device's leaf and an `add` otherwise, and records the answer's view of it.
    /// mls-ds refusing it as a duplicate (`LeafRecoveryAlreadyOpen`: one open request per exact
    /// device) records that coordinate for five minutes; a coordinate another transition took
    /// (`StaleCoordinates`) is left to a later sync.
    pub(super) async fn ensure_own_leaf_recovery(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
        state: &Value,
    ) -> Result<(), MLSError> {
        let current = chat_wire::canonicalize_wire_coordinate(&state["coordinates"], Some(cid))?;
        let is_own = |row: &Value| row["userDid"].as_str() == Some(self.account_did.as_str());
        let active = state["participants"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|participant| is_own(participant) && participant["status"] == "active");
        if current["lifecycle"] != "active" || !active {
            return Ok(());
        }
        let db = self.require_db_mls()?;
        let holds_leaf = state["leaves"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|leaf| is_own(leaf) && leaf["deviceId"] == canonical_dev_id);
        let key = chat_wire::own_leaf_recovery_key(cid);
        let now = now_ms();
        let record = db
            .backend()
            .get_account_meta(&key)?
            .map(|raw| serde_json::from_str::<Value>(&raw))
            .transpose()?;
        let is_channel = state
            .get("conversationKind")
            .and_then(Value::as_str)
            .is_some_and(|k| k == "channel")
            || db
                .backend()
                .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                .as_deref()
                == Some("channel");
        if record.is_some_and(|record| {
            !chat_wire::own_leaf_recovery_superseded_by_own_leaf(&record, holds_leaf)
                && chat_wire::own_leaf_recovery_open_for_kind(
                    &record, &current, cid, now, is_channel,
                )
        }) {
            return Ok(());
        }
        let recovery_kind = if holds_leaf { "replace" } else { "add" };
        let own_admission_proof: Option<Value> = if recovery_kind == "add" {
            db.backend()
                .get_account_meta(chat_wire::OWN_ADMISSION_PROOF_META_KEY)?
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        } else {
            None
        };
        let recovery_request_id = uuid::Uuid::new_v4().to_string();
        let body = chat_wire::leaf_recovery_request_body_with_admission_proof(
            &recovery_request_id,
            &self.account_did,
            canonical_dev_id,
            &derive_key_id(signer.public()),
            auth_gen,
            &current,
            recovery_kind,
            &chat_wire::now_rfc3339_millis(),
            own_admission_proof.as_ref(),
        )?;
        let record = match self
            .submit_signed_chat_op(
                session_token,
                canonical_dev_id,
                Some(auth_gen),
                CanonicalOperation::RequestLeafRecovery,
                &body,
                signer,
            )
            .await
        {
            Ok(answer) => self.own_request_record(
                &answer["recovery"],
                cid,
                canonical_dev_id,
                &recovery_request_id,
                &current,
            )?,
            Err(error) => match refusal_code(&error).as_deref() {
                Some("LeafRecoveryAlreadyOpen") => json!({
                    "boundCoordinate": current,
                    "recoveryKind": recovery_kind,
                    "expiresAtMs": now + 300_000,
                }),
                Some("StaleCoordinates") => return Ok(()),
                _ => return Err(error),
            },
        };
        db.write_tx(|tx| tx.put_account_meta(&key, &record.to_string(), now))
    }

    /// The roster a Welcome sequenced at `transition_seq` attested as `expected_hash`, when the
    /// current one has moved on since. Candidates come from the current roster, the Welcome's own
    /// members and the entries after it; only one that hashes to `expected_hash` is returned.
    async fn attested_roster_before_later_changes(
        &self,
        session: &SyncSessionContext<'_>,
        cid: &str,
        transition_seq: i64,
        current: &Value,
        welcome_dids: &BTreeSet<String>,
        expected_hash: &[u8],
    ) -> Option<Value> {
        use crate::wasm_channel_scaling::{
            roster_before_entries, roster_matches_hash, roster_with_attested_roles,
            roster_with_exact_members,
        };
        let members_only = roster_with_exact_members(current, welcome_dids);
        if roster_matches_hash(&members_only, expected_hash) {
            return Some(members_only);
        }
        let later = self
            .ds_signed_get(
                session.session_token,
                session.canonical_dev_id,
                "blue.catbird.chat.getEntries",
                &[
                    ("actorDeviceId", session.canonical_dev_id),
                    ("afterSeq", &transition_seq.to_string()),
                    ("conversationId", cid),
                    ("limit", "100"),
                ],
                session.signer,
            )
            .await
            .ok()?;
        let entries = later["entries"].as_array().map_or(&[][..], Vec::as_slice);
        let (earlier, unknown_roles) = roster_before_entries(current, entries, welcome_dids);
        roster_with_attested_roles(earlier, &unknown_roles, expected_hash)
    }

    /// Ask for a new Welcome, when the pending one can no longer be checked against the roster.
    async fn request_welcome_repair(
        &self,
        session: &SyncSessionContext<'_>,
        cid: &str,
    ) -> Result<(), MLSError> {
        tracing::warn!(
            conversation_id = cid,
            "the roster moved on before this Welcome was joined; asking for a new leaf"
        );
        let response = self
            .ds_signed_get(
                session.session_token,
                session.canonical_dev_id,
                "blue.catbird.chat.getConversationState",
                &[
                    ("actorDeviceId", session.canonical_dev_id),
                    ("conversationId", cid),
                ],
                session.signer,
            )
            .await?;
        self.ensure_own_leaf_recovery(
            session.session_token,
            session.canonical_dev_id,
            session.signer,
            session.auth_gen,
            cid,
            response.get("state").unwrap_or(&response),
        )
        .await
    }

    /// This device's pending Welcomes ([`Self::join_pending_welcome`]); `welcomed` collects the
    /// conversation of every one listed, joined or not.
    pub(super) async fn sync_pending_welcomes(
        &self,
        session: &SyncSessionContext<'_>,
        inventory_session_id: Option<&str>,
        subscription: Option<&mut SubscriptionSetup>,
        welcomed: &mut BTreeSet<String>,
        failures: &mut Vec<ConversationSyncFailure>,
    ) -> Result<u32, MLSError> {
        let owned_sid = if inventory_session_id.is_none() && subscription.is_none() {
            self.acquire_inventory_session_id_wasm(
                session.session_token,
                session.canonical_dev_id,
                session.signer,
            )
            .await?
        } else {
            None
        };
        let mut pages = InventoryPages::new(subscription);
        let mut joined = 0u32;
        loop {
            let resp = pages
                .read(
                    self,
                    session,
                    "blue.catbird.chat.getPendingWelcomes",
                    inventory_session_id.or(owned_sid.as_deref()),
                )
                .await?;
            let welcomes = resp
                .get("items")
                .or_else(|| resp.get("welcomes"))
                .or_else(|| resp.get("deliveries"))
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or_default();
            joined = joined.saturating_add(
                self.apply_welcome_page(
                    session,
                    welcomes,
                    pages.for_subscription(),
                    welcomed,
                    failures,
                )
                .await?,
            );
            if !pages.has_more() {
                return Ok(joined);
            }
        }
    }

    async fn apply_welcome_page(
        &self,
        session: &SyncSessionContext<'_>,
        welcomes: &[Value],
        subscribing: bool,
        welcomed: &mut BTreeSet<String>,
        failures: &mut Vec<ConversationSyncFailure>,
    ) -> Result<u32, MLSError> {
        let welcome_targets: Vec<(&str, &Value)> = welcomes
            .iter()
            .filter_map(|raw_item| {
                let w_env = raw_item
                    .get("welcome")
                    .filter(|v| v.is_object())
                    .unwrap_or(raw_item);
                let coords = w_env
                    .get("coordinates")
                    .or_else(|| raw_item.get("coordinates"))
                    .unwrap_or(&Value::Null);
                let cid = coords
                    .get("conversationId")
                    .or_else(|| w_env.get("conversationId"))
                    .or_else(|| raw_item.get("conversationId"))
                    .and_then(|v| v.as_str())?;
                Some((cid, raw_item))
            })
            .collect();
        if subscribing
            && (welcome_targets.len() != welcomes.len()
                || welcome_targets.iter().any(|(cid, _)| cid.is_empty()))
        {
            return Err(MLSError::InvalidState("InventoryIncomplete".into()));
        }
        for &(cid, _) in &welcome_targets {
            welcomed.insert(cid.to_owned());
        }
        let results: Vec<(String, Result<bool, MLSError>)> = stream::iter(welcome_targets)
            .map(|(cid, raw_item)| async move {
                let res = self
                    .join_pending_welcome(session, raw_item, cid, subscribing)
                    .await;
                (cid.to_owned(), res)
            })
            .buffer_unordered(MAX_CONCURRENT_ROOM_TASKS)
            .collect()
            .await;
        let mut joined = 0u32;
        for (cid, res) in results {
            match res {
                Ok(joined_one) => joined = joined.saturating_add(u32::from(joined_one)),
                Err(error) => failures.push(ConversationSyncFailure {
                    conversation_id: cid,
                    error: Box::new(error),
                }),
            }
        }
        Ok(joined)
    }

    /// One pending Welcome `raw_item` of `cid`: joined as the Welcome of its verified
    /// fulfillment and acknowledged (`true`); acknowledged only, when this conversation is
    /// already joined (its row and MLS group exist); or neither joined nor acknowledged when it
    /// is a direct request's or does not verify yet (`false`: a later sync retries it). A row
    /// a reset retired joins only as such a verified Welcome.
    async fn join_pending_welcome(
        &self,
        session: &SyncSessionContext<'_>,
        raw_item: &Value,
        cid: &str,
        subscribing: bool,
    ) -> Result<bool, MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
        } = *session;
        let _guard = self.room_sync.acquire(cid).await;
        let w_env = raw_item
            .get("welcome")
            .filter(|v| v.is_object())
            .unwrap_or(raw_item);
        let welcome_id = w_env
            .get("welcomeId")
            .or_else(|| raw_item.get("welcomeId"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if subscribing && welcome_id.is_empty() {
            return Err(MLSError::InvalidState("InventoryIncomplete".into()));
        }
        let coords = w_env
            .get("coordinates")
            .or_else(|| raw_item.get("coordinates"))
            .unwrap_or(&Value::Null);
        let transition_seq = w_env
            .get("transitionSeq")
            .or_else(|| raw_item.get("transitionSeq"))
            .or_else(|| w_env.get("seq"))
            .and_then(|v| v.as_i64())
            .unwrap_or(1);

        let is_dr_welcome = w_env.get("$type").and_then(|t| t.as_str())
            == Some("blue.catbird.chat.defs#directRequestWelcomeView");
        let db = self.require_db_mls()?;
        // Already joined: the local row and its MLS group. A row whose group a verified reset
        // retired joins again like a new device, only through a verified recovery Welcome.
        let retired = match db.backend().get_conversation(cid)? {
            Some(row) if self.is_retired(&row)? => Some(row),
            Some(_) => {
                let has_pending_request = db
                    .backend()
                    .list_requests(None)?
                    .iter()
                    .any(|r| r.conversation_id == cid && r.consent != "accepted");
                let status_str = w_env.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if !welcome_id.is_empty()
                    && status_str != "acknowledged"
                    && !is_dr_welcome
                    && !has_pending_request
                {
                    let coords_canon = chat_wire::canonicalize_wire_coordinate(coords, Some(cid))
                        .or_else(|_| self.load_or_build_conversation_coords(cid))?;
                    let ack_body = json!({
                        "$type": "blue.catbird.chat.defs#welcomeAcknowledgementBody",
                        "signatureDomain": "CATBIRD-CHAT-WELCOME-ACK\0",
                        "welcomeId": welcome_id,
                        "transitionSeq": transition_seq,
                        "coordinates": coords_canon,
                        "actorDid": self.account_did,
                        "actorDeviceId": canonical_dev_id,
                        "keyId": derive_key_id(signer.public()),
                        "authGeneration": auth_gen,
                        "idempotencyKey": uuid::Uuid::new_v4().to_string(),
                        "signedAt": chat_wire::now_rfc3339_millis(),
                    });
                    let ack = self
                        .submit_signed_chat_op(
                            session_token,
                            canonical_dev_id,
                            Some(auth_gen),
                            CanonicalOperation::AcknowledgeWelcome,
                            &ack_body,
                            signer,
                        )
                        .await;
                    if subscribing {
                        ack?;
                    }
                }
                return Ok(false);
            }
            None => None,
        };

        let sequencer_did = w_env
            .get("sequencerDid")
            .or_else(|| raw_item.get("sequencerDid"))
            .and_then(|v| v.as_str())
            .unwrap_or(&self.home_ds_did);
        let Ok(welcome_bytes) = w_env
            .get("opaqueWelcome")
            .or_else(|| raw_item.get("opaqueWelcome"))
            .or_else(|| w_env.get("welcome").and_then(|w| w.get("opaqueWelcome")))
            .or_else(|| w_env.get("bytes"))
            .ok_or_else(|| MLSError::invalid_input("missing opaqueWelcome"))
            .and_then(chat_wire::json_bytes)
        else {
            if subscribing {
                return Err(MLSError::InvalidState("InventoryIncomplete".into()));
            }
            return Ok(false);
        };
        // A direct-request Welcome joins only through the checked `C33` import (signed
        // publication, coordinator outcome and `I13` receipt), never here: the DS's direct view
        // is refused and not acknowledged.
        if is_dr_welcome {
            if subscribing
                && !db
                    .backend()
                    .list_requests(None)?
                    .iter()
                    .any(|row| row.conversation_id == cid)
            {
                return Err(MLSError::InvalidState("InventoryIncomplete".into()));
            }
            return Ok(false);
        }
        let recovery_session = SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
        };
        let next = match self
            .join_recovery_welcome(
                &recovery_session,
                &RecoveryWelcomeInput {
                    view: raw_item,
                    cid,
                    transition_seq,
                    welcome_bytes: &welcome_bytes,
                    sequencer_did,
                    retired: retired.as_ref(),
                },
            )
            .await
        {
            Ok(next) => next,
            Err(error) if subscribing => return Err(error),
            Err(error) => {
                // Neither joined nor acknowledged: a later sync retries it.
                tracing::warn!(conversation_id = cid, %error, "Welcome not joined");
                return Ok(false);
            }
        };

        if !welcome_id.is_empty() {
            let ack_body = json!({
                "$type": "blue.catbird.chat.defs#welcomeAcknowledgementBody",
                "signatureDomain": "CATBIRD-CHAT-WELCOME-ACK\0",
                "welcomeId": welcome_id,
                "transitionSeq": transition_seq,
                "coordinates": next,
                "actorDid": self.account_did,
                "actorDeviceId": canonical_dev_id,
                "keyId": derive_key_id(signer.public()),
                "authGeneration": auth_gen,
                "idempotencyKey": uuid::Uuid::new_v4().to_string(),
                "signedAt": chat_wire::now_rfc3339_millis(),
            });
            let ack = self
                .submit_signed_chat_op(
                    session_token,
                    canonical_dev_id,
                    Some(auth_gen),
                    CanonicalOperation::AcknowledgeWelcome,
                    &ack_body,
                    signer,
                )
                .await;
            if subscribing {
                ack?;
            }
        }
        Ok(true)
    }

    /// Join `cid` from a generic Welcome only as the verified Welcome of the signed
    /// `leafRecoveryFulfillmentEntry` sequenced at its `transition_seq` (mls-ds makes the added
    /// device a recipient of that entry), so a direct request's Welcome, which has none, never
    /// joins here. Its I13 receipt must verify under the retained sequencer and bind that exact
    /// entry sequence and signed request. Staged without consuming it, the Welcome's group must
    /// hold the fulfiller `actorDid#actorDeviceId` under its PDS-authorized key; the body verifies
    /// under that key and must deliver exactly these Welcome bytes to this device under the
    /// request whose `addLeafByRecovery` adds it. A `retired` row (its group erased by a verified reset)
    /// rejoins only at its generation or a later one, in place: its history, unread count and
    /// pinned sequencer stay. Joined, every leaf is PDS-authorized (`I4`) and the body's signed
    /// `next` must name the group: it becomes the conversation's coordinates, with the cursor at
    /// `transition_seq`, and the fulfillment answered this device's own request.
    ///
    /// The recovery attestation in the Welcome's GroupInfo, whose signature staging verifies
    /// under the Welcome sender's leaf, grants this device its verified roster only when that
    /// sender is exactly the fulfiller's leaf ([`chat_wire::attested_roster`]). Its history policy
    /// is accepted only after the signed fulfillment, next coordinate and sequencer receipt
    /// verify; an absent or malformed policy fails closed OFF. Returns `next`, for acknowledgement.
    #[allow(clippy::too_many_arguments)]
    async fn join_recovery_welcome(
        &self,
        session: &SyncSessionContext<'_>,
        input: &RecoveryWelcomeInput<'_>,
    ) -> Result<Value, MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            ..
        } = *session;
        let RecoveryWelcomeInput {
            view,
            cid,
            transition_seq,
            welcome_bytes,
            sequencer_did,
            retired,
        } = *input;
        let ts = now_ms();
        let operation_secs = ts.max(0) as u64 / 1000;
        let refused = |what: &str| MLSError::Cryptography(format!("recovery Welcome: {what}"));
        let after = transition_seq.saturating_sub(1).to_string();
        let page = self
            .ds_signed_get(
                session_token,
                canonical_dev_id,
                "blue.catbird.chat.getEntries",
                &[
                    ("actorDeviceId", canonical_dev_id),
                    ("afterSeq", &after),
                    ("conversationId", cid),
                    ("limit", "1"),
                ],
                signer,
            )
            .await?;
        let entry = page["entries"]
            .get(0)
            .filter(|entry| {
                entry["seq"] == transition_seq
                    && chat_wire::signed_entry_kind(entry).is_ok_and(|kind| {
                        matches!(
                            kind,
                            SignedMutationKind::LeafRecoveryFulfillment
                                | SignedMutationKind::BatchMembershipFulfillment
                        )
                    })
            })
            .ok_or_else(|| {
                refused(
                    "no leafRecoveryFulfillmentEntry or batchMembershipFulfillmentEntry at its transitionSeq",
                )
            })?;
        let fulfillment_kind = chat_wire::signed_entry_kind(entry)?;
        let signed = &entry["signedRequest"];
        let fulfiller_did = signed["body"]["actorDid"].as_str().unwrap_or_default();
        let fulfiller_device = signed["body"]["actorDeviceId"].as_str().unwrap_or_default();
        let fulfiller_leaf = format!("{fulfiller_did}#{fulfiller_device}").into_bytes();
        let w_env = view
            .get("welcome")
            .filter(|v| v.is_object())
            .unwrap_or(view);
        let metadata_author_did = signed
            .pointer("/body/metadataSnapshot/authorProof/authorDid")
            .and_then(Value::as_str);
        let metadata_author_device = signed
            .pointer("/body/metadataSnapshot/authorProof/authorDeviceId")
            .and_then(Value::as_str);

        let db = self.require_db_mls()?;
        let is_channel = fulfillment_kind == SignedMutationKind::BatchMembershipFulfillment
            || view.get("conversationKind").and_then(Value::as_str) == Some("channel")
            || w_env.get("conversationKind").and_then(Value::as_str) == Some("channel")
            || db
                .backend()
                .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                .as_deref()
                == Some("channel")
            || db
                .backend()
                .get_account_meta(&format!("expected_channel_binding:{cid}"))?
                .is_some();

        // Out-of-band `RatchetTree` check (`Spec §6.2 #1`): inspect GroupInfo inside a read-only
        // overlay (zero OPFS mutation). When extension `2` is omitted (all `channel` Welcomes and
        // trees >128 KiB), fetch binary TLS tree via `blue.catbird.chat.getRatchetTree`; OpenMLS
        // checks `tree_hash(fetched) == GroupContext.tree_hash` fail-closed before installing (`O8`).
        let oob_tree_info = {
            let overlay = KvWriteOverlay::new(db.backend());
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
            if let Some(old_row) = retired {
                if let Some(mut old_group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_row.group_id))
                        .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
                {
                    old_group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete retired group: {e:?}")))?;
                }
            }
            let MlsMessageBodyIn::Welcome(welcome_peek) =
                MlsMessageIn::tls_deserialize_exact(welcome_bytes)
                    .map_err(|e| MLSError::Cryptography(format!("deserialize Welcome: {e:?}")))?
                    .extract()
            else {
                return Err(MLSError::Cryptography("not a Welcome".into()));
            };
            catbird_mls::sim_hooks::peek_welcome_oob_ratchet_tree_info(
                &provider,
                &build_join_config(),
                welcome_peek,
            )
            .map_err(|e| MLSError::Cryptography(format!("peek Welcome OOB tree info: {e:?}")))?
        };
        let oob_ratchet_tree = if !oob_tree_info.has_inline_ratchet_tree {
            let gen_hint = signed
                .pointer("/body/next/generation")
                .or_else(|| w_env.pointer("/coordinates/generation"))
                .or_else(|| view.pointer("/coordinates/generation"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            Some(
                self.fetch_out_of_band_ratchet_tree(
                    session_token,
                    cid,
                    gen_hint,
                    oob_tree_info.epoch,
                    &oob_tree_info.tree_hash,
                    canonical_dev_id,
                    signer,
                )
                .await?,
            )
        } else {
            None
        };

        let mut candidate_dids: BTreeMap<String, ()> = BTreeMap::new();
        if is_channel {
            // Scheduled `D-1` (`Spec §6.4 #4`): on `channel`, synchronously verify ONLY own DID,
            // fulfiller DID, and `metadataAuthorProof` admin DID — never trigger a 1,000-PDS storm.
            candidate_dids.insert(self.account_did.clone(), ());
            if !fulfiller_did.is_empty() {
                candidate_dids.insert(fulfiller_did.to_owned(), ());
            }
            if let Some(adid) = metadata_author_did {
                candidate_dids.insert(adid.to_owned(), ());
            }
        } else {
            chat_wire::collect_dids_from_json(view, &mut candidate_dids);
            chat_wire::collect_dids_from_json(entry, &mut candidate_dids);
            candidate_dids.insert(self.account_did.clone(), ());
        }
        // Staged over `KvWriteOverlay`: OpenMLS's one-time KeyPackageBundle deletion never
        // reaches `openmls_kv` before the fulfillment verifies.
        let (
            fulfiller_key,
            attestation,
            ff03_transfer_bytes,
            leaf_dids,
            leaf_count_in_tree,
            recipient_ref_bytes,
        ) = {
            let overlay = KvWriteOverlay::new(db.backend());
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
            if let Some(old_row) = retired {
                if let Some(mut old_group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_row.group_id))
                        .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
                {
                    old_group
                        .delete(provider.storage())
                        .map_err(|e| MLSError::Internal(format!("delete retired group: {e:?}")))?;
                }
            }
            let MlsMessageBodyIn::Welcome(ref_welcome) =
                MlsMessageIn::tls_deserialize_exact(welcome_bytes)
                    .map_err(|e| MLSError::Cryptography(format!("deserialize Welcome: {e:?}")))?
                    .extract()
            else {
                return Err(MLSError::Cryptography("not a Welcome".into()));
            };
            let [welcome_recipient] = ref_welcome.secrets() else {
                return Err(MLSError::Cryptography(
                    "recovery Welcome must address one device".into(),
                ));
            };
            let recipient_ref_bytes = welcome_recipient.new_member().as_slice().to_vec();
            let (staged, attestation, ff03_ext) = stage_welcome_with_tree_and_ff03(
                &provider,
                welcome_bytes,
                oob_ratchet_tree.clone(),
                operation_secs,
            )?;
            let mut fulfiller_key = None;
            let mut leaf_dids = Vec::new();
            let mut leaf_count_in_tree = 0u32;
            for member in staged.members() {
                leaf_count_in_tree = leaf_count_in_tree.saturating_add(1);
                let identity = member.credential.serialized_content();
                if let Ok((did, _)) = chat_wire::parse_scoped_credential_did_device(identity) {
                    if !is_channel {
                        candidate_dids.insert(did.clone(), ());
                    }
                    leaf_dids.push(did);
                }
                if identity == fulfiller_leaf.as_slice() {
                    fulfiller_key = Some(member.signature_key);
                }
            }
            let fulfiller_key =
                fulfiller_key.ok_or_else(|| refused("the fulfiller is no member of its group"))?;
            let from_fulfiller = staged.welcome_sender().is_ok_and(|sender| {
                sender.credential().serialized_content() == fulfiller_leaf.as_slice()
                    && sender.signature_key().as_slice() == fulfiller_key.as_slice()
            });
            (
                fulfiller_key,
                attestation.filter(|_| from_fulfiller),
                ff03_ext.filter(|_| from_fulfiller),
                leaf_dids,
                leaf_count_in_tree,
                recipient_ref_bytes,
            )
        };
        let peer_map = self
            .verify_peer_device_keys_batch(session_token, candidate_dids.keys().cloned())
            .await?;
        if chat_wire::authorized_device_key(fulfiller_did, fulfiller_device, &peer_map)
            != Some(fulfiller_key.as_slice())
        {
            return Err(refused(
                "the fulfiller's leaf key is not its authorized key",
            ));
        }
        let (body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            signed,
            fulfillment_kind,
            &fulfiller_key,
        )?;
        let next = match fulfillment_kind {
            SignedMutationKind::LeafRecoveryFulfillment => chat_wire::fulfillment_welcome_next(
                &body,
                cid,
                welcome_bytes,
                &self.account_did,
                canonical_dev_id,
            )?,
            SignedMutationKind::BatchMembershipFulfillment => {
                let (next, _, _) =
                    catbird_mls::client::channel_scaling::verify_rebuilt_batch_welcome_components(
                        welcome_bytes,
                        &body,
                        cid,
                        &self.account_did,
                        canonical_dev_id,
                        Some(w_env),
                    )?;
                next
            }
            _ => return Err(refused("unsupported Welcome fulfillment kind")),
        };
        if let Some(own_raw) = db
            .backend()
            .get_account_meta(&chat_wire::own_leaf_recovery_key(cid))?
        {
            if let Ok(own) = serde_json::from_str::<Value>(&own_raw) {
                let prior = chat_wire::canonicalize_wire_coordinate(&body["prior"], None)?;
                if chat_wire::own_recovery_welcome_conflicts_for_kind(
                    &own,
                    &body,
                    &prior,
                    &recipient_ref_bytes,
                    is_channel,
                ) {
                    return Err(MLSError::Cryptography(
                        "recovery Welcome differs from this device's request".into(),
                    ));
                }
            }
        }
        let generation = next["generation"].as_i64().unwrap_or_default();
        if retired.is_some_and(|row| generation < row.generation) {
            return Err(refused("joins a generation before the retired one"));
        }
        let history_backup = attestation
            .as_deref()
            .and_then(|attestation| {
                chat_wire::attested_history_backup(attestation, cid, generation)
                    .ok()
                    .flatten()
            })
            .unwrap_or(false);
        let attested_invite_links = attestation.as_deref().and_then(|attestation| {
            chat_wire::attested_active_invite_links(attestation, cid, generation)
                .ok()
                .flatten()
        });
        let mut joined_member_count: Option<u32> = None;
        let mut joined_leaf_count: Option<u32> = Some(leaf_count_in_tree);
        let roster = match attestation.as_deref() {
            Some(att) => match chat_wire::attested_roster_hash(att, cid, generation) {
                Ok(Some(expected_hash)) => {
                    use subtle::ConstantTimeEq as _;
                    let complete = self
                        .fetch_complete_conversation_roster_with_signer(
                            session_token,
                            cid,
                            canonical_dev_id,
                            signer,
                        )
                        .await?;
                    let current_roster =
                        catbird_mls::client::channel_scaling::roster_value_from_paginated_participants(
                            &complete.participants,
                        )?;
                    let verified_roster = if complete
                        .roster_hash
                        .as_slice()
                        .ct_eq(&expected_hash)
                        .unwrap_u8()
                        == 1
                    {
                        current_roster
                    } else {
                        let welcome_dids: BTreeSet<String> =
                            std::iter::once(self.account_did.clone())
                                .chain(leaf_dids.iter().cloned())
                                .collect();
                        let resolved = self
                            .attested_roster_before_later_changes(
                                session,
                                cid,
                                transition_seq,
                                &current_roster,
                                &welcome_dids,
                                &expected_hash,
                            )
                            .await;
                        match resolved {
                            Some(roster) => roster,
                            None => {
                                let moved_on = complete.roster_version
                                    > next["stateVersion"].as_i64().unwrap_or(0);
                                if moved_on {
                                    self.request_welcome_repair(session, cid).await?;
                                }
                                return Err(MLSError::Cryptography(
                                    "O8: paginated getConversationRoster rosterHash differs from 0xFF01 attestation"
                                        .into(),
                                ));
                            }
                        }
                    };
                    if !std::iter::once(self.account_did.as_str())
                        .chain(leaf_dids.iter().map(String::as_str))
                        .all(|did| chat_wire::roster_active(Some(&verified_roster), did))
                    {
                        return Err(MLSError::Cryptography(
                            "O8: paginated roster is not consistent with joined MLS group leaves"
                                .into(),
                        ));
                    }
                    joined_member_count = Some(complete.member_count);
                    joined_leaf_count = Some(complete.leaf_count.max(leaf_count_in_tree));
                    Some(verified_roster)
                }
                Ok(None) => chat_wire::attested_roster(
                    att,
                    cid,
                    generation,
                    &self.account_did,
                    &leaf_dids,
                )
                .inspect_err(|error| {
                    tracing::warn!(conversation_id = cid, %error, "joining without a verified roster")
                })
                .ok(),
                Err(error) => {
                    tracing::warn!(conversation_id = cid, %error, "joining without a verified roster");
                    None
                }
            },
            None => {
                tracing::warn!(conversation_id = cid, "joining without a verified roster");
                None
            }
        };
        // A retired row keeps its pinned sequencer: the `I13` trust anchor no view replaces.
        let sequencer_did = retired
            .map(|row| row.sequencer_did.as_str())
            .filter(|pinned| !pinned.is_empty())
            .unwrap_or(sequencer_did);
        self.verify_control_entry_receipt(
            session_token,
            sequencer_did,
            cid,
            entry,
            &body,
            &request_digest,
        )
        .await?;
        db.write_tx(|tx| {
            // Workstream C `C-Q1` (`openmls#2316`): stage final Welcome adoption strictly inside a
            // copy-on-write `KvWriteOverlay`, committing the `KvWriteBatch` to OPFS SQLite ONLY
            // after staging, `into_group`, `I4` / scheduled `D-1`, coordinate, metadata, and
            // two-way workspace-binding checks succeed.
            let overlay = KvWriteOverlay::new(tx);
            let (
                group_id,
                group_epoch,
                title,
                decrypted_binding,
                metadata_row_opt,
                channel_d1_state,
            ) = {
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
                if let Some(old_row) = retired {
                    if let Some(mut old_group) =
                        MlsGroup::load(provider.storage(), &GroupId::from_slice(&old_row.group_id))
                            .map_err(|e| MLSError::Internal(format!("load retired group: {e:?}")))?
                    {
                        old_group.delete(provider.storage()).map_err(|e| {
                            MLSError::Internal(format!("delete retired group: {e:?}"))
                        })?;
                    }
                }
                let (staged, _) = stage_welcome_with_tree(
                    &provider,
                    welcome_bytes,
                    oob_ratchet_tree.clone(),
                    operation_secs,
                )?;
                let sender = staged
                    .welcome_sender()
                    .map_err(|e| MLSError::Cryptography(format!("welcome_sender: {e:?}")))?;
                chat_wire::verify_leaf_pds_map_i4(
                    sender.credential().serialized_content(),
                    sender.signature_key().as_slice(),
                    &peer_map,
                )?;
                let mut group = staged
                    .into_group(&provider)
                    .map_err(|e| MLSError::Cryptography(format!("into_group: {e:?}")))?;
                let mut channel_d1_state = is_channel.then(
                    catbird_mls::client::channel_scaling::ChannelD1VerificationState::default,
                );
                for m in group.members() {
                    let cred_pair = chat_wire::parse_scoped_credential_did_device(
                        m.credential.serialized_content(),
                    )
                    .ok();
                    let sync_required = !is_channel
                        || cred_pair.as_ref().is_some_and(|(leaf_did, leaf_dev)| {
                            *leaf_did == self.account_did
                                || (*leaf_did == fulfiller_did && *leaf_dev == fulfiller_device)
                                || (Some(leaf_did.as_str()) == metadata_author_did
                                    && metadata_author_device.is_none_or(|d| d == leaf_dev))
                        });
                    if sync_required {
                        chat_wire::verify_leaf_pds_map_i4(
                            m.credential.serialized_content(),
                            m.signature_key.as_slice(),
                            &peer_map,
                        )?;
                        if let (Some(ref mut d1), Some((leaf_did, leaf_dev))) =
                            (&mut channel_d1_state, &cred_pair)
                        {
                            d1.upsert_leaf(
                                leaf_did,
                                leaf_dev,
                                m.signature_key.as_slice(),
                                catbird_mls::client::channel_scaling::ChannelD1LeafStatus::Verified,
                                ts,
                            );
                        }
                    } else if let (Some(ref mut d1), Some((leaf_did, leaf_dev))) =
                        (&mut channel_d1_state, &cred_pair)
                    {
                        d1.upsert_leaf(
                            leaf_did,
                            leaf_dev,
                            m.signature_key.as_slice(),
                            catbird_mls::client::channel_scaling::ChannelD1LeafStatus::Pending,
                            ts,
                        );
                    }
                }
                chat_wire::require_coordinate_names_group(&next, &group, &provider)?;
                let snapshot = &body["metadataSnapshot"];
                let mut title = None;
                let mut decrypted_binding: Option<catbird_mls::metadata::WorkspaceBinding> = None;
                let mut decrypted_role_at_origin: Option<String> = None;
                let mut metadata_decrypted = false;
                let mut metadata_row_opt = None;
                if let Some((m_epoch, m_ver, meta)) =
                    chat_wire::try_decrypt_group_metadata_snapshot(&mut group, &provider, snapshot)
                {
                    metadata_decrypted = true;
                    let role_at_origin = chat_wire::metadata_snapshot_role_at_origin(snapshot);
                    decrypted_role_at_origin = role_at_origin.map(str::to_owned);
                    if let Some(ref binding) = meta.workspace_binding {
                        catbird_mls::metadata::validate_workspace_binding(binding)?;
                        if role_at_origin != Some("admin") {
                            return Err(MLSError::NotAuthorized {
                                reason: format!(
                                    "UnverifiedWorkspaceBinding: Welcome metadata workspaceBinding authored by non-admin role `{}`",
                                    role_at_origin.unwrap_or("<missing>")
                                ),
                            });
                        }
                    }
                    decrypted_binding = meta.workspace_binding.clone();
                    let row = chat_wire::group_metadata_row_from_v1(cid, m_ver, m_epoch, &meta, ts)?;
                    title = row.title.clone();
                    metadata_row_opt = Some(row);
                }
                let expected_key = format!("expected_channel_binding:{cid}");
                if let Some(expected_raw) = tx.get_account_meta(&expected_key)? {
                    if !metadata_decrypted {
                        return Err(MLSError::NotAuthorized {
                            reason: "UnverifiedWorkspaceBinding: Welcome omitted or failed to decrypt group metadata required to verify workspaceBinding".into(),
                        });
                    }
                    let expected_val: Value = serde_json::from_str(&expected_raw)?;
                    let exp_group_did = expected_val["groupDid"].as_str().unwrap_or_default();
                    let exp_space_uri =
                        expected_val["channelSpaceUri"].as_str().unwrap_or_default();
                    let exp_rkey = expected_val["channelRkey"].as_str().unwrap_or_default();
                    let exp_seq_did = expected_val["sequencerDid"].as_str().unwrap_or_default();
                    let status = catbird_mls::metadata::verify_two_way_workspace_binding(
                        cid,
                        sequencer_did,
                        decrypted_binding.as_ref(),
                        decrypted_role_at_origin.as_deref(),
                        catbird_mls::metadata::WorkspaceSpaceRecordObservation::Found {
                            group_did: exp_group_did,
                            channel_space_uri: exp_space_uri,
                            channel_rkey: exp_rkey,
                            record_conversation_id: cid,
                            record_sequencer_did: exp_seq_did,
                        },
                    );
                    if let catbird_mls::metadata::WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                        reason,
                    } = status
                    {
                        return Err(MLSError::NotAuthorized {
                            reason: format!("UnverifiedWorkspaceBinding: {reason}"),
                        });
                    }
                }
                (
                    group.group_id().as_slice().to_vec(),
                    group.epoch().as_u64() as i64,
                    title,
                    decrypted_binding,
                    metadata_row_opt,
                    channel_d1_state,
                )
            };
            // All Welcome staging, I4/D-1, coordinate, and two-way binding checks passed:
            // atomically commit the OpenMLS KV overlay now.
            overlay.into_batch().apply(tx)?;
            wasm_archive_policy::accept_recovery_attestation(
                tx,
                cid,
                transition_seq,
                history_backup,
                ts,
            )?;
            if let Some(row) = metadata_row_opt {
                tx.upsert_group_metadata(&row)?;
                tx.put_account_meta(
                    &format!("metadata_snapshot_json:{cid}"),
                    &body["metadataSnapshot"].to_string(),
                    ts,
                )?;
            }
            let expected_key = format!("expected_channel_binding:{cid}");
            if tx.get_account_meta(&expected_key)?.is_some() {
                tx.delete_account_meta(&expected_key)?;
            }
            if let Some(ref d1) = channel_d1_state {
                tx.put_account_meta(
                    &catbird_mls::client::channel_scaling::channel_d1_state_key(cid),
                    &serde_json::to_string(d1)?,
                    ts,
                )?;
            }
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group_id.clone(),
                generation,
                epoch: group_epoch,
                last_seq: transition_seq,
                sequencer_did: sequencer_did.to_string(),
                space_uri: Some(crate::wasm_client::conversation_space_uri(
                    sequencer_did,
                    cid,
                    generation,
                )),
                title,
                unread_count: retired.map_or(0, |row| row.unread_count),
                updated_at_ms: ts,
            })?;
            match &roster {
                Some(roster) => store_roster(tx, cid, roster, ts)?,
                None => clear_roster_baseline(tx, cid)?,
            }
            let is_channel_convo = is_channel
                || decrypted_binding.is_some()
                || tx
                    .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                    .is_some_and(|k| k == "channel");
            if is_channel_convo {
                tx.put_account_meta(
                    &crate::security_policy::conversation_kind_key(cid),
                    "channel",
                    ts,
                )?;
                let ff01_era = attestation.as_deref().and_then(|att| {
                    chat_wire::attested_channel_era(att, cid, generation)
                        .ok()
                        .flatten()
                });
                let has_sibling_add_or_replace = body
                    .pointer("/manifest/leafChanges")
                    .and_then(Value::as_array)
                    .is_some_and(|changes| {
                        changes.iter().any(|ch| {
                            ch.get("$type").and_then(Value::as_str)
                                == Some("blue.catbird.chat.defs#removeLeaf")
                        })
                    });
                let has_join_add = !has_sibling_add_or_replace
                    && (ff03_transfer_bytes.is_some()
                        || fulfillment_kind == SignedMutationKind::BatchMembershipFulfillment
                        || body.get("recoveryRequestId").is_some());
                let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
                if let Ok(Some(joined_group)) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&group_id))
                {
                    crate::wasm_channel_archive::ingest_channel_welcome_archive_state_tx(
                        tx,
                        &joined_group,
                        &provider,
                        cid,
                        generation.max(0) as u64,
                        transition_seq,
                        decrypted_binding.as_ref().map(
                            catbird_mls::client::channel_archive::ChannelHistoryVisibilityDto::from_binding,
                        ),
                        has_join_add,
                        has_sibling_add_or_replace,
                        ff01_era.as_ref(),
                        ff03_transfer_bytes.as_deref(),
                        &self.account_did,
                        ts,
                    )?;
                }
                if let Some(ref roster) = roster {
                    record_roster_roles_in_timeline(tx, cid, transition_seq, roster, ts)?;
                }
                if let Some(mc) = joined_member_count {
                    tx.put_account_meta(
                        &catbird_mls::client::channel_scaling::channel_member_count_key(cid),
                        &mc.to_string(),
                        ts,
                    )?;
                }
                if let Some(lc) = joined_leaf_count {
                    tx.put_account_meta(
                        &catbird_mls::client::channel_scaling::channel_leaf_count_key(cid),
                        &lc.to_string(),
                        ts,
                    )?;
                }
                // Schedule 24h jittered join self-update (`Spec §6.3 #4`).
                let join_delay = catbird_mls::client::channel_scaling::compute_join_self_update_delay_ms(
                    cid,
                    generation,
                    canonical_dev_id,
                );
                tx.put_account_meta(
                    &catbird_mls::client::channel_scaling::channel_join_self_update_due_key(
                        cid, generation,
                    ),
                    &ts.saturating_add(join_delay).to_string(),
                    ts,
                )?;
                tx.put_account_meta(
                    &catbird_mls::client::channel_scaling::channel_last_path_update_ms_key(cid),
                    &ts.to_string(),
                    ts,
                )?;
                tx.put_account_meta(
                    &catbird_mls::client::channel_scaling::channel_own_sent_since_update_key(cid),
                    "0",
                    ts,
                )?;
            }
            if let Some(ref binding) = decrypted_binding {
                record_post_policy_in_timeline(tx, cid, transition_seq, binding.post_policy, ts)?;
            }
            let invite_link_baseline = VerifiedInviteLinkTable::from_baseline(
                attested_invite_links.clone().unwrap_or_default(),
            )?;
            store_invite_links(tx, cid, &invite_link_baseline, ts)?;
            // The fulfillment answered this device's own request.
            tx.delete_account_meta(&chat_wire::own_leaf_recovery_key(cid))?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next.to_string(), ts)
        })?;
        if let Some(old_row) = retired {
            self.evict_epoch_roster_cache(&old_row.group_id);
        }
        Ok(next)
    }

    /// Fulfills at most one leaf recovery of `cid` per pass: the oldest that
    /// `getConversationState.pendingLeafRecoveryRequests` lists and this device authorizes
    /// itself, and only while it is a current leaf of the active local group. A request is
    /// authorized by exactly one of:
    /// - the acceptance authorization this device stored for it
    ///   ([`chat_wire::leaf_recovery_authorization`]) when it verified that requester's
    ///   participant acceptance together with the invitation the acceptance names;
    /// - its `signedRequest`, verified under the PDS-authorized key of exactly the requester
    ///   device ([`chat_wire::leaf_recovery_request_authorization`]), signed at this device's
    ///   verified coordinate by a requester entitled to it there
    ///   ([`chat_wire::recovery_request_entitled`]).
    ///
    /// Any other request, one signed at another coordinate, and one whose requester is not
    /// entitled are skipped: no delivery service can make this device add a device. A
    /// `signedRequest` that does not verify, or a listed request, reservation or KeyPackage that
    /// is not exactly the authorized one ([`chat_wire::authorized_recovery_reservation`],
    /// [`chat_wire::require_recovery_key_package`]), is an error before any effect.
    ///
    /// An `add` commits an Add of the KeyPackage; a `replace` removes the requester device's
    /// exact leaf and adds the KeyPackage in one Commit. When this device holds a verified
    /// roster, the Welcome's GroupInfo attests it to the joiner
    /// ([`chat_wire::recovery_attestation_extension`]). The Commit is journaled before HTTP
    /// ([`Self::submit_own_commit`]).
    ///
    /// Consume-once: a request is bound to exactly the coordinate it was signed (or accepted)
    /// at, and every transition, this fulfillment included, moves the conversation past that
    /// coordinate, so no request ever matches twice. An acceptance authorization bound to any
    /// other coordinate is dropped, and this device's verified answer consumes it.
    pub(crate) async fn fulfill_leaf_recovery(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
    ) -> Result<u32, MLSError> {
        let _guard = self.room_sync.acquire(cid).await;
        let session = SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
        };
        let (recovered, _) = self
            .fulfill_leaf_recovery_with_state(&session, cid, None, None)
            .await?;
        Ok(recovered)
    }

    pub(crate) async fn fulfill_approved_invite_request(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
        recovery_request_id: &str,
    ) -> Result<bool, MLSError> {
        let _guard = self.room_sync.acquire(cid).await;
        let session = SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
        };
        let (recovered, _) = self
            .fulfill_leaf_recovery_with_state(&session, cid, None, Some(recovery_request_id))
            .await?;
        Ok(recovered > 0)
    }

    pub(super) async fn fulfill_leaf_recovery_with_state(
        &self,
        session: &SyncSessionContext<'_>,
        cid: &str,
        preloaded_state: Option<Value>,
        target_request_id: Option<&str>,
    ) -> Result<(u32, Option<Value>), MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
        } = *session;
        // Channel scaling path (`Spec §6.3 #1–#3`): batch up to 64 recoveries/leaves per Commit,
        // strictly separating `joinAdd` from `add`/`replace`/`leave`, with deterministic jitter.
        if target_request_id.is_none()
            && self
                .require_db_mls()?
                .backend()
                .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                .as_deref()
                == Some("channel")
        {
            return self
                .fulfill_channel_membership_batches_with_state(
                    session_token,
                    canonical_dev_id,
                    signer,
                    auth_gen,
                    cid,
                    preloaded_state,
                )
                .await;
        }
        // Generation-scoped `joinAdd` fulfillments can burst (e.g. a group link shared in a
        // thread). Fulfill them sequentially so each Welcome carries the updated MLS tree,
        // bounded to 20 per sync pass so no single group starves others (`Spec §5.5`).
        const MAX_SEQUENTIAL_JOIN_ADDS: usize = 20;
        let mut total_fulfilled = 0u32;
        let mut next_state = preloaded_state;
        let mut last_unused_state = None;
        for step in 0..MAX_SEQUENTIAL_JOIN_ADDS {
            let (count, hit_stale_join_add, remaining_state) = self
                .fulfill_single_leaf_recovery_with_state(
                    session,
                    cid,
                    next_state.take(),
                    target_request_id,
                )
                .await?;
            total_fulfilled = total_fulfilled.saturating_add(count);
            last_unused_state = remaining_state;
            if target_request_id.is_some() && count > 0 {
                break;
            }
            let has_more_join_adds = !stored_invite_links(self.require_db_mls()?.backend(), cid)?
                .pending_join_adds
                .is_empty();
            if !has_more_join_adds {
                break;
            }
            if count == 0 {
                if hit_stale_join_add && step + 1 < MAX_SEQUENTIAL_JOIN_ADDS {
                    if let Some(convo) = self.require_db_mls()?.backend().get_conversation(cid)? {
                        let (_, refreshed_state) = self
                            .read_room_entries_locked(
                                session_token,
                                canonical_dev_id,
                                signer,
                                &convo,
                            )
                            .await?;
                        next_state = refreshed_state;
                        continue;
                    }
                }
                break;
            }
        }
        Ok((total_fulfilled, last_unused_state))
    }

    async fn fetch_verified_mailbox_keys_chain_wasm(
        &self,
        session_token: &str,
        target_did: &str,
        tip_epoch: u64,
        inline_tip_car: Option<&[u8]>,
    ) -> Result<(Vec<labyrinth_protocol::EpochPublicHeader>, u64), MLSError> {
        const COLLECTION: &str = "blue.catbird.partridge.mailboxKeys";
        const MAX_CHAIN_EPOCHS: usize = 64;
        let max_car_bytes = catbird_mls::labyrinth::repo_proof::MAX_CAR_ARCHIVE_BYTES;
        let resolved_doc = self
            .resolve_did_document(session_token, target_did)
            .await?
            .ok_or_else(|| {
                MLSError::Cryptography(format!("S2b missing DID document for `{target_did}`"))
            })?;
        let parsed_doc =
            atproto_spaces::did_resolver::DidDocument::parse_json(target_did, &resolved_doc)
                .map_err(|e| {
                    MLSError::Cryptography(format!(
                        "S2b malformed DID document for `{target_did}`: {e}"
                    ))
                })?;
        let pds_endpoint = parsed_doc
            .pds_endpoint()
            .map_err(|e| {
                MLSError::Cryptography(format!(
                    "S2b missing PDS endpoint in DID document for `{target_did}`: {e}"
                ))
            })?
            .to_owned();
        let atproto_key = parsed_doc
            .atproto_key
            .as_ref()
            .and_then(crate::wasm_util::repo_signing_key)
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "S2b missing #atproto key in DID document for `{target_did}`"
                ))
            })?;

        let tip_rkey = format!("{tip_epoch:012}");
        let tip_header = if let Some(inline) = inline_tip_car {
            let decoded = match chat_wire::decode_verified_car_mailbox_keys_header(
                inline,
                target_did,
                &tip_rkey,
                &atproto_key,
            ) {
                Ok(Some(found)) => Some(found),
                _ => chat_wire::decode_verified_car_mailbox_keys_header(
                    inline,
                    target_did,
                    "self",
                    &atproto_key,
                )?,
            };
            let Some((header, commit_rev)) = decoded else {
                return Err(MLSError::Cryptography(
                    "S2b inline mailboxKeysProof excluded tip epoch".into(),
                ));
            };
            self.observe_pds_repo_rev_floor_wasm(
                target_did,
                &commit_rev,
                &format!("mailboxKeys `{target_did}/{tip_rkey}`"),
            )?;
            header
        } else {
            let mut found = None;
            for rkey in [tip_rkey.as_str(), "self"] {
                if let Ok(car) = self
                    .fetch_pds_record_car_wasm(
                        &pds_endpoint,
                        target_did,
                        COLLECTION,
                        rkey,
                        max_car_bytes,
                    )
                    .await
                {
                    if let Some((header, commit_rev)) =
                        chat_wire::decode_verified_car_mailbox_keys_header(
                            &car,
                            target_did,
                            rkey,
                            &atproto_key,
                        )?
                    {
                        self.observe_pds_repo_rev_floor_wasm(
                            target_did,
                            &commit_rev,
                            &format!("mailboxKeys `{target_did}/{rkey}`"),
                        )?;
                        found = Some(header);
                        break;
                    }
                }
            }
            found.ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "S2b mailboxKeys epoch {tip_epoch} absent on PDS for `{target_did}`"
                ))
            })?
        };

        let mut chain = vec![tip_header];
        let mut cursor = tip_epoch;
        while chain.len() < MAX_CHAIN_EPOCHS {
            let last = chain.last().expect("non-empty chain");
            if last.is_genesis() {
                break;
            }
            let Some(prev_seq) = cursor.checked_sub(1) else {
                break;
            };
            let prev_rkey = format!("{prev_seq:012}");
            let car = self
                .fetch_pds_record_car_wasm(
                    &pds_endpoint,
                    target_did,
                    COLLECTION,
                    &prev_rkey,
                    max_car_bytes,
                )
                .await?;
            let Some((prev_header, commit_rev)) =
                chat_wire::decode_verified_car_mailbox_keys_header(
                    &car,
                    target_did,
                    &prev_rkey,
                    &atproto_key,
                )?
            else {
                return Err(MLSError::Cryptography(format!(
                    "S2b missing predecessor mailboxKeys epoch {prev_seq} for `{target_did}`"
                )));
            };
            self.observe_pds_repo_rev_floor_wasm(
                target_did,
                &commit_rev,
                &format!("mailboxKeys `{target_did}/{prev_rkey}`"),
            )?;
            chain.push(prev_header);
            cursor = prev_seq;
        }
        chain.reverse();
        let floor_seq = chain.first().map(|h| h.seq).unwrap_or(0);
        Ok((chain, floor_seq))
    }

    pub(crate) async fn verify_leaf_recovery_admission_proof_wasm(
        &self,
        session: &SyncSessionContext<'_>,
        check: &AdmissionProofCheck<'_>,
    ) -> Result<Option<bool>, MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            ..
        } = *session;
        let AdmissionProofCheck {
            authorization,
            requester_did,
            requester_device_id,
            requester_key,
            group_leaves_with_keys,
        } = *check;
        // Returns Ok(None) when absent, Ok(Some(false)) for valid SiblingLeafApproval,
        // Ok(Some(true)) for valid RecoveryChainProof.
        let Some(proof) = authorization.get("admissionProof").filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let req_pk: [u8; 32] = requester_key.try_into().map_err(|_| {
            MLSError::Cryptography("admissionProof requester key must be 32 bytes".into())
        })?;
        match proof.get("$type").and_then(Value::as_str) {
            Some("blue.catbird.chat.defs#siblingLeafApproval") => {
                let auth_gen = authorization["authGeneration"].as_i64().unwrap_or(0);
                chat_wire::verify_sibling_leaf_approval(
                    proof,
                    requester_did,
                    requester_device_id,
                    &req_pk,
                    auth_gen,
                    group_leaves_with_keys,
                )?;
                Ok(Some(false))
            }
            Some("blue.catbird.chat.defs#recoveryChainProof") => {
                let (epoch_number, _, _, inline_car) =
                    chat_wire::parse_recovery_chain_proof_wire(proof)?;
                let (chain, floor_seq) = self
                    .fetch_verified_mailbox_keys_chain_wasm(
                        session_token,
                        requester_did,
                        epoch_number,
                        inline_car.as_deref(),
                    )
                    .await?;
                let anchor_key = chat_wire::partridge_epoch_anchor_key(requester_did);
                let db = self.require_db_mls()?;
                let pinned_anchor = db
                    .backend()
                    .get_account_meta(&anchor_key)?
                    .and_then(|raw| chat_wire::decode_partridge_epoch_anchor(&raw));
                let mut trusted_ancestor_keys = Vec::new();
                if requester_did == self.account_did {
                    for (leaf_did, leaf_dev, leaf_pk) in group_leaves_with_keys {
                        if leaf_did != requester_did
                            || leaf_dev == requester_device_id
                            || *leaf_pk == req_pk
                        {
                            continue;
                        }
                        if leaf_dev == canonical_dev_id {
                            trusted_ancestor_keys.push(*leaf_pk);
                        } else {
                            let pk_hex = hex::encode(leaf_pk);
                            if db
                                .backend()
                                .get_account_meta(&format!("recognized_own_device:{leaf_dev}"))?
                                .is_some_and(|stored| stored.eq_ignore_ascii_case(&pk_hex))
                            {
                                trusted_ancestor_keys.push(*leaf_pk);
                            }
                        }
                    }
                } else {
                    for (leaf_did, leaf_dev, leaf_pk) in group_leaves_with_keys {
                        if leaf_did == requester_did
                            && leaf_dev != requester_device_id
                            && *leaf_pk != req_pk
                        {
                            trusted_ancestor_keys.push(*leaf_pk);
                        }
                    }
                }
                let verified = chat_wire::verify_recovery_chain_proof_anchored(
                    proof,
                    requester_did,
                    requester_device_id,
                    &req_pk,
                    &chain,
                    floor_seq,
                    pinned_anchor,
                    &trusted_ancestor_keys,
                )?;
                if pinned_anchor.is_none_or(|(pin_seq, _)| verified.latest.seq > pin_seq) {
                    let encoded = chat_wire::encode_partridge_epoch_anchor(
                        verified.latest.seq,
                        &verified.latest.head,
                    );
                    db.write_tx(|tx| tx.put_account_meta(&anchor_key, &encoded, now_ms()))?;
                }
                Ok(Some(true))
            }
            other => Err(MLSError::Cryptography(format!(
                "unsupported admissionProof $type: {other:?}"
            ))),
        }
    }

    async fn fulfill_single_leaf_recovery_with_state(
        &self,
        session: &SyncSessionContext<'_>,
        cid: &str,
        preloaded_state: Option<Value>,
        target_request_id: Option<&str>,
    ) -> Result<(u32, bool, Option<Value>), MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            ..
        } = *session;
        let db = self.require_db_mls()?;
        let authorization_key = chat_wire::leaf_recovery_authorization_key(cid);
        let closed = self.is_conversation_closed(cid)?;
        let local = self.local_coordinates(cid)?;
        let mut acceptance = None;
        if let Some(stored) = db.backend().get_account_meta(&authorization_key)? {
            let authorization: Value = serde_json::from_str(&stored)?;
            let bound = chat_wire::canonicalize_wire_coordinate(
                &authorization["boundCoordinate"],
                Some(cid),
            )?;
            if closed || local.as_ref() != Some(&bound) {
                // A later step superseded it: it can never apply again.
                db.write_tx(|tx| tx.delete_account_meta(&authorization_key))?;
            } else {
                acceptance = Some(authorization);
            }
        }
        let (Some(prior_coords), Some(convo)) = (
            local.filter(|_| !closed),
            db.backend().get_conversation(cid)?,
        ) else {
            return Ok((0, false, preloaded_state));
        };
        let prior_generation = prior_coords["generation"].as_i64().unwrap_or(-1);
        // `(did, device)` and `(did, device, sig_key)` of every current leaf of the active local group.
        let epoch_roster = self.cached_epoch_roster(&convo.group_id, convo.epoch)?;
        let leaves = epoch_roster.leaves;
        let leaves_with_keys = epoch_roster.leaves_with_keys;
        if !leaves
            .iter()
            .any(|(did, device)| *did == self.account_did && device == canonical_dev_id)
        {
            return Ok((0, false, preloaded_state));
        }
        let convo_uuid = uuid::Uuid::parse_str(cid)
            .map_err(|e| MLSError::invalid_input(format!("conversation id: {e}")))?;
        let resp = match preloaded_state {
            Some(resp) => resp,
            None => match self
                .ds_signed_get(
                    session_token,
                    canonical_dev_id,
                    "blue.catbird.chat.getConversationState",
                    &[("actorDeviceId", canonical_dev_id), ("conversationId", cid)],
                    signer,
                )
                .await
            {
                Ok(resp) => resp,
                // A removed device is no current leaf and owes no fulfillment; its removal still
                // arrives through `getEntries`.
                Err(error) if is_removal_refusal(&error) => return Ok((0, false, None)),
                Err(error) => return Err(error),
            },
        };
        let roster = stored_roster(db.backend(), cid)?;
        let invite_links = stored_invite_links(db.backend(), cid)?;
        let requests = leaf_recovery_requests(&resp, target_request_id);
        let mut peer_map = BTreeMap::new();
        let select_ctx = LeafRecoverySelectionContext {
            cid,
            prior_coords: &prior_coords,
            prior_generation,
            leaves: &leaves,
            leaves_with_keys: &leaves_with_keys,
            roster: roster.as_ref(),
            invite_links: &invite_links,
            acceptance: acceptance.as_ref(),
        };
        let Some((authorization, kp_bytes, kp_ref)) = self
            .select_authorized_leaf_recovery_request(
                session,
                &select_ctx,
                &resp,
                &requests,
                &mut peer_map,
            )
            .await?
        else {
            return Ok((0, false, Some(resp)));
        };
        let target = LeafRecoveryFulfillmentTarget {
            cid,
            convo,
            convo_uuid,
            prior_coords,
            roster,
            resp,
        };
        self.stage_and_submit_leaf_recovery_commit(
            session,
            target,
            authorization,
            &kp_bytes,
            &kp_ref,
            &mut peer_map,
        )
        .await
    }

    async fn select_authorized_leaf_recovery_request(
        &self,
        session: &SyncSessionContext<'_>,
        ctx: &LeafRecoverySelectionContext<'_>,
        resp: &Value,
        requests: &[&Value],
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
    ) -> Result<Option<(Value, Vec<u8>, Vec<u8>)>, MLSError> {
        let mut cached_own_devices: Option<Value> = None;
        for &request in requests {
            if request["requesterDeviceStatus"].as_str() == Some("pending_approval")
                || request["deviceStatus"].as_str() == Some("pending_approval")
                || request["status"].as_str() == Some("pending_approval")
            {
                tracing::info!(
                    conversation_id = ctx.cid,
                    "leaf recovery: refusing pending_approval target device"
                );
                continue;
            }
            let is_join_add_kind = request["recoveryKind"].as_str() == Some("joinAdd");
            let verified_join_add = is_join_add_kind
                .then(|| {
                    request["recoveryRequestId"]
                        .as_str()
                        .and_then(|id| ctx.invite_links.pending_join_adds.get(id))
                })
                .flatten();
            if is_join_add_kind && verified_join_add.is_none() {
                tracing::info!(
                    conversation_id = ctx.cid,
                    "leaf recovery: skipping unverified joinAdd request without local O8 proof"
                );
                continue;
            }
            let accepted = (!is_join_add_kind)
                .then(|| {
                    ctx.acceptance.filter(|authorization| {
                        authorization["recoveryRequestId"] == request["recoveryRequestId"]
                    })
                })
                .flatten();
            let authorization = if let Some(join_auth) = verified_join_add {
                match self
                    .verify_join_add_leaf_recovery_request(
                        session, ctx, request, join_auth, resp, peer_map,
                    )
                    .await?
                {
                    Some(auth) => auth,
                    None => continue,
                }
            } else {
                match accepted {
                    Some(authorization) => authorization.clone(),
                    None if request["signedRequest"].is_null() => {
                        tracing::info!(
                            conversation_id = ctx.cid,
                            "leaf recovery: skipping a request nobody signed"
                        );
                        continue;
                    }
                    None => {
                        match self
                            .verify_signed_leaf_recovery_request(
                                session,
                                ctx,
                                request,
                                resp,
                                peer_map,
                                &mut cached_own_devices,
                            )
                            .await?
                        {
                            Some(auth) => auth,
                            None => continue,
                        }
                    }
                }
            };
            let (kp_bytes, kp_ref) = chat_wire::authorized_recovery_reservation(
                &authorization,
                request,
                &resp["state"]["coordinates"],
                ctx.prior_coords,
                ctx.cid,
            )?;
            return Ok(Some((authorization, kp_bytes, kp_ref)));
        }
        Ok(None)
    }

    async fn verify_join_add_leaf_recovery_request(
        &self,
        session: &SyncSessionContext<'_>,
        ctx: &LeafRecoverySelectionContext<'_>,
        request: &Value,
        join_auth: &invite_link::VerifiedJoinAddAuthorization,
        resp: &Value,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
    ) -> Result<Option<Value>, MLSError> {
        let refused = |what: &str| MLSError::Cryptography(format!("leaf recovery: {what}"));
        let (Some(did), Some(device)) = (
            request["requesterDid"].as_str(),
            request["requesterDeviceId"].as_str(),
        ) else {
            return Err(refused("the request names no requester device"));
        };
        if join_auth.bound_generation != ctx.prior_generation
            || join_auth.requester_did != did
            || join_auth.requester_device_id != device
            || (did == self.account_did && device == session.canonical_dev_id)
        {
            tracing::info!(
                conversation_id = ctx.cid,
                "leaf recovery: skipping joinAdd outside current generation or own device"
            );
            return Ok(None);
        }
        if resp["state"]["leaves"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|leaf| {
                leaf["userDid"].as_str() == Some(did)
                    && leaf["deviceId"].as_str() == Some(device)
                    && leaf["status"].as_str() == Some("pending_approval")
            })
        {
            tracing::info!(
                conversation_id = ctx.cid,
                "leaf recovery: refusing pending_approval leaf in state for joinAdd"
            );
            return Ok(None);
        }
        if ctx
            .leaves
            .iter()
            .any(|(leaf_did, leaf_dev)| leaf_did == did && leaf_dev == device)
        {
            tracing::info!(
                conversation_id = ctx.cid,
                "leaf recovery: skipping joinAdd whose device already holds a leaf"
            );
            return Ok(None);
        }
        if let Some(verified_roster) = ctx.roster {
            if !chat_wire::roster_active(Some(verified_roster), did) {
                tracing::info!(
                    conversation_id = ctx.cid,
                    "leaf recovery: refusing joinAdd for non-active participant"
                );
                return Ok(None);
            }
        }
        if !self.channel_admits_recovery(ctx.cid, did).await {
            return Ok(None);
        }
        // `I4` (`ADR-009`): verify current PDS device key before authorizing Welcome.
        let _ = self
            .pds_device_key(session.session_token, peer_map, did, device)
            .await?;
        Ok(Some(chat_wire::join_add_authorization(join_auth)))
    }

    /// Mandatory §5.5 OD-1A Check (a) before any fulfillment that adds a leaf: on a workspace
    /// channel, `did` must be a current member its Space policy lets read it. Anything that keeps
    /// this from being checked refuses the add.
    async fn channel_admits_recovery(&self, cid: &str, did: &str) -> bool {
        self.workspace_admits_add(cid, did)
            .await
            .unwrap_or_else(|err| {
                tracing::warn!(
                    conversation_id = cid,
                    requester_did = did,
                    %err,
                    "leaf recovery: cannot check channel admission; refusing the add"
                );
                false
            })
    }

    async fn verify_signed_leaf_recovery_request(
        &self,
        session: &SyncSessionContext<'_>,
        ctx: &LeafRecoverySelectionContext<'_>,
        request: &Value,
        resp: &Value,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
        cached_own_devices: &mut Option<Value>,
    ) -> Result<Option<Value>, MLSError> {
        let refused = |what: &str| MLSError::Cryptography(format!("leaf recovery: {what}"));
        let (Some(did), Some(device)) = (
            request["requesterDid"].as_str(),
            request["requesterDeviceId"].as_str(),
        ) else {
            return Err(refused("the request names no requester device"));
        };
        if resp["state"]["leaves"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|leaf| {
                leaf["userDid"].as_str() == Some(did)
                    && leaf["deviceId"].as_str() == Some(device)
                    && leaf["status"].as_str() == Some("pending_approval")
            })
        {
            tracing::info!(
                conversation_id = ctx.cid,
                "leaf recovery: refusing pending_approval leaf in state"
            );
            return Ok(None);
        }
        // `I4` (`ADR-009`): the PDS-authorized key of exactly that device.
        let key = self
            .pds_device_key(session.session_token, peer_map, did, device)
            .await?;
        // P0 S2b (closes WASM `pending_approval` gap, parity with native):
        // For own-DID siblings, verify via `getOwnDevices` that the target
        // device is `status == "active"`, `verificationTier == "verified"`,
        // and has an identical public key on DS and PDS.
        if did == self.account_did {
            if cached_own_devices.is_none() {
                *cached_own_devices = Some(
                    self.ds_signed_get(
                        session.session_token,
                        session.canonical_dev_id,
                        "blue.catbird.chat.getOwnDevices",
                        &[
                            ("actorDeviceId", session.canonical_dev_id),
                            ("limit", "100"),
                        ],
                        session.signer,
                    )
                    .await?,
                );
            }
            let items = cached_own_devices
                .as_ref()
                .and_then(|response| response.get("items"))
                .and_then(Value::as_array)
                .ok_or_else(|| refused("getOwnDevices returned no device list"))?;
            let own_device = items
                .iter()
                .map(|item| item.get("device").unwrap_or(item))
                .find(|candidate| candidate["deviceId"].as_str() == Some(device))
                .ok_or_else(|| refused("own requester absent from getOwnDevices"))?;
            if own_device["status"].as_str() != Some("active") {
                return Err(refused("own requester is not active"));
            }
            if own_device["verificationTier"].as_str() != Some("verified") {
                return Err(refused("own requester verificationTier is not verified"));
            }
            if chat_wire::json_bytes(&own_device["signaturePublicKey"])? != key {
                return Err(refused("own requester key differs between PDS and home DS"));
            }
        }
        let body = chat_wire::verify_signed_mutation_body(
            &request["signedRequest"],
            SignedMutationKind::LeafRecoveryRequest,
            &key,
        )?;
        let authorization = chat_wire::leaf_recovery_request_authorization(&body, ctx.cid)?;
        if authorization["boundCoordinate"] != *ctx.prior_coords {
            tracing::info!(
                conversation_id = ctx.cid,
                "leaf recovery: skipping a request signed at another coordinate"
            );
            return Ok(None);
        }
        let verified_admission = self
            .require_db_mls()?
            .backend()
            .get_account_meta(&chat_wire::verified_participant_admission_key(ctx.cid, did))?
            .is_some();
        let has_admission_proof_field = authorization
            .get("admissionProof")
            .is_some_and(|v| !v.is_null());
        let verified_proof_is_chain = if authorization["recoveryKind"] == "add" {
            match self
                .verify_leaf_recovery_admission_proof_wasm(
                    session,
                    &AdmissionProofCheck {
                        authorization: &authorization,
                        requester_did: did,
                        requester_device_id: device,
                        requester_key: &key,
                        group_leaves_with_keys: ctx.leaves_with_keys,
                    },
                )
                .await
            {
                Ok(res) => res,
                Err(err) => {
                    tracing::warn!(
                        conversation_id = ctx.cid,
                        requester_did = did,
                        requester_device_id = device,
                        error = %err,
                        "P0 S2b: rejecting leaf recovery add with invalid admissionProof"
                    );
                    None
                }
            }
        } else {
            None
        };
        let prior_verified_zero_leaf_device = authorization["recoveryKind"] == "add"
            && !has_admission_proof_field
            && verified_proof_is_chain.is_none()
            && !ctx
                .leaves
                .iter()
                .any(|(leaf_did, leaf_dev)| leaf_did == did && leaf_dev == device)
            && {
                let req_key_id = derive_key_id(&key);
                let expected_accept_binding = format!("{device}|{req_key_id}");
                let expected_pk_hex = hex::encode(&key);
                let backend = self.require_db_mls()?.backend();
                let from_acceptance = backend
                    .get_account_meta(&chat_wire::verified_admitted_device_key(ctx.cid, did))?
                    .is_some_and(|v| v == expected_accept_binding);
                let from_reset = backend
                    .get_account_meta(&chat_wire::verified_reset_prior_leaf_key(
                        ctx.cid,
                        ctx.prior_generation,
                        did,
                        device,
                    ))?
                    .is_some_and(|v| v.eq_ignore_ascii_case(&expected_pk_hex));
                from_acceptance || from_reset
            };
        let admission_proof_verified =
            verified_proof_is_chain.is_some() || prior_verified_zero_leaf_device;
        let own_sibling_ok = if did == self.account_did && authorization["recoveryKind"] == "add" {
            let expected_hex = hex::encode(&key);
            let locally_recognized = self
                .require_db_mls()?
                .backend()
                .get_account_meta(&format!("recognized_own_device:{device}"))?
                .is_some_and(|stored_hex| stored_hex.eq_ignore_ascii_case(&expected_hex));
            locally_recognized || verified_proof_is_chain == Some(true)
        } else {
            true
        };
        if !own_sibling_ok
            || !chat_wire::recovery_request_entitled(
                &authorization,
                ctx.leaves,
                ctx.roster,
                verified_admission,
                admission_proof_verified,
                &self.account_did,
                session.canonical_dev_id,
            )
        {
            tracing::info!(
                conversation_id = ctx.cid,
                "leaf recovery: skipping a request this device cannot entitle"
            );
            return Ok(None);
        }
        if authorization["recoveryKind"] == "add"
            && !self.channel_admits_recovery(ctx.cid, did).await
        {
            return Ok(None);
        }
        Ok(Some(authorization))
    }

    async fn stage_and_submit_leaf_recovery_commit(
        &self,
        session: &SyncSessionContext<'_>,
        target: LeafRecoveryFulfillmentTarget<'_>,
        authorization: Value,
        kp_bytes: &[u8],
        kp_ref: &[u8],
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
    ) -> Result<(u32, bool, Option<Value>), MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id,
            signer,
            auth_gen,
        } = *session;
        let LeafRecoveryFulfillmentTarget {
            cid,
            convo,
            convo_uuid,
            prior_coords,
            roster,
            resp,
        } = target;
        let refused = |what: &str| MLSError::Cryptography(format!("leaf recovery: {what}"));
        let db = self.require_db_mls()?;
        let (Some(recovery_request_id), Some(target_did), Some(target_device_id)) = (
            authorization["recoveryRequestId"].as_str(),
            authorization["requesterDid"].as_str(),
            authorization["requesterDeviceId"].as_str(),
        ) else {
            return Err(refused("malformed authorization"));
        };
        // `I4` (`ADR-009`): the requester device's PDS-authorized key.
        let target_key = self
            .pds_device_key(session_token, peer_map, target_did, target_device_id)
            .await?;
        let target_identity = format!("{target_did}#{target_device_id}");
        let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let prior_epoch = prior_coords["epoch"].as_u64().unwrap_or(0);
        let prior_gen = prior_coords["generation"].as_i64().unwrap_or(0);
        let prior_group_id = chat_wire::json_bytes(&prior_coords["groupId"])?;
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;
        let replace = authorization["recoveryKind"] == "replace";
        let history_backup = wasm_archive_policy::current_enabled(db.backend(), cid)?;
        let active_invite_links = stored_invite_links(db.backend(), cid)?.active_sorted();
        let is_channel = db
            .backend()
            .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
            .as_deref()
            == Some("channel");
        let group_info_extensions = if is_channel {
            let is_join_add = authorization["recoveryKind"] == "joinAdd";
            crate::wasm_channel_scaling::channel_welcome_extensions(
                db.backend(),
                &crate::wasm_channel_scaling::ChannelWelcomeContext {
                    cid,
                    generation: prior_gen,
                    next_epoch: prior_epoch.saturating_add(1),
                    roster: roster.as_ref(),
                    has_join_add: is_join_add,
                    has_sibling_add_or_replace: !is_join_add,
                },
            )?
        } else {
            vec![chat_wire::recovery_attestation_extension_with_invite_links(
                cid,
                prior_gen,
                roster.as_ref(),
                history_backup,
                Some(&active_invite_links),
            )?]
        };
        let transition_uuid = uuid::Uuid::new_v4();
        let transition_id = transition_uuid.to_string();
        let welcome_id = uuid::Uuid::new_v4().to_string();

        // Staged and merged over `KvWriteOverlay` before HTTP (`I6`), so a refusal or a lost
        // answer never forks the local OpenMLS epoch state.
        let overlay = KvWriteOverlay::new(db.backend());
        let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
        let MlsMessageBodyIn::KeyPackage(kp_in) = MlsMessageIn::tls_deserialize_exact(kp_bytes)
            .map_err(|e| MLSError::Cryptography(format!("deserialize recovery KP: {e:?}")))?
            .extract()
        else {
            return Err(refused("reservation holds no KeyPackage"));
        };
        let operation_secs = now_ms().max(0) as u64 / 1000;
        let validated_kp = kp_in
            .validate_with_lifetime_policy(
                provider.crypto(),
                ProtocolVersion::Mls10,
                LeafNodeLifetimePolicy::VerifyAt(operation_secs),
            )
            .map_err(|e| MLSError::Cryptography(format!("validate recovery KP: {e:?}")))?;
        chat_wire::require_recovery_key_package(
            &authorization,
            &validated_kp,
            kp_ref,
            &target_key,
            &provider,
        )?;
        let Some(mut group) =
            MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
        else {
            return Ok((0, false, Some(resp)));
        };
        // A newer peer Commit must be reconciled by `getEntries` before a request bound to its
        // MLS coordinate can be fulfilled.
        let (local_gch, local_ctag) =
            chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
        if !group.is_active()
            || convo.generation != prior_gen
            || convo.group_id != prior_group_id
            || group.epoch().as_u64() != prior_epoch
            || local_gch.as_slice() != prior_gch.as_slice()
            || local_ctag.as_slice() != prior_ctag.as_slice()
        {
            return Ok((0, false, Some(resp)));
        }
        // An add adds a device the tree does not hold; a replace removes the requester device's
        // one current leaf in the same Commit.
        let held: Vec<LeafNodeIndex> = group
            .members()
            .filter(|member| member.credential.serialized_content() == target_identity.as_bytes())
            .map(|member| member.index)
            .collect();
        if held.len() != usize::from(replace) {
            return Err(refused(if replace {
                "the requester device holds no leaf to replace"
            } else {
                "the requester device already holds a leaf"
            }));
        }
        let stage_ctx = CommitStageContext {
            conversation_id: cid,
            convo_uuid: &convo_uuid,
            group_id: &convo.group_id,
            transition_uuid: &transition_uuid,
            prior_gen,
            prior_sv,
            prior_epoch,
            prior_gch: &prior_gch,
            prior_ctag: &prior_ctag,
        };
        let staged = stage_mls_commit_in_overlay(
            db.backend(),
            &mut group,
            &provider,
            &stage_ctx,
            |group, provider| {
                let mut builder = group
                    .commit_builder()
                    .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(operation_secs))
                    .propose_removals(held)
                    .propose_adds([validated_kp])
                    .force_self_update(true)
                    .load_psks(provider.storage())
                    .map_err(|e| MLSError::Cryptography(format!("recovery commit: {e:?}")))?
                    // Only channels deliver the ratchet tree out of band.
                    .use_ratchet_tree_extension(!is_channel);
                builder = builder
                    .create_group_info_with_extensions(group_info_extensions)
                    .map_err(|e| MLSError::Cryptography(format!("recovery attestation: {e:?}")))?;
                let bundle = builder
                    .build(provider.rand(), provider.crypto(), signer, |_| true)
                    .map_err(|e| MLSError::Cryptography(format!("recovery commit: {e:?}")))?
                    .stage_commit(provider)
                    .map_err(|e| MLSError::Cryptography(format!("stage recovery commit: {e:?}")))?;
                let welcome_out = bundle
                    .to_welcome_msg()
                    .ok_or_else(|| refused("the Commit carries no Welcome"))?;
                let commit_out = bundle.into_commit();
                Ok((commit_out, Some(welcome_out)))
            },
        )?;
        drop(provider);
        let kv_batch = overlay.into_batch();
        let group_id = convo.group_id;
        let welcome_bytes = staged
            .welcome_bytes
            .as_deref()
            .ok_or_else(|| refused("the Commit carries no Welcome"))?;
        let manifest = json!({
            "participantChanges": [],
            "leafChanges": chat_wire::recovery_leaf_changes(&authorization, kp_ref),
            "leafRecoveryRequestId": recovery_request_id,
            "welcomeBundle": {
                "welcomeId": welcome_id,
                "framing": "mlsMessage",
                "contentType": "welcome",
                "opaqueWelcome": { "$bytes": STANDARD.encode(welcome_bytes) },
                "sha256": STANDARD.encode(Sha256::digest(welcome_bytes)),
                "deliveries": [{
                    "recipientDid": target_did,
                    "recipientDeviceId": target_device_id,
                    "provenance": {
                        "recoveryRequestId": recovery_request_id,
                        "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
                    }
                }]
            }
        });
        // Journaled before HTTP; a lost answer leaves the staged epoch to this Commit's own echo
        // in sync.
        let (fulfill_body, pending) = build_commit_transition_envelope(CommitEnvelopeParams {
            conversation_id: cid,
            transition_id,
            group_id: &group_id,
            prior_gen,
            prior_sv,
            prior: prior_coords,
            actor_did: &self.account_did,
            actor_device_id: canonical_dev_id,
            signer_public_key: signer.public(),
            auth_gen,
            staged,
            kv_batch,
            spec: CommitTransitionSpec {
                body_type: "blue.catbird.chat.defs#leafRecoveryFulfillmentBody",
                signature_domain: "CATBIRD-CHAT-LEAF-RECOVERY-FULFILL\0",
                manifest,
                leave_request_id: None,
                recovery_request_id: Some(recovery_request_id.to_string()),
                removed_participant_did: None,
            },
        })?;
        match self
            .submit_own_commit(
                session_token,
                canonical_dev_id,
                auth_gen,
                signer,
                &fulfill_body,
                pending,
            )
            .await
        {
            Ok(_) => {
                if authorization["recoveryKind"] == "joinAdd" {
                    let ts = now_ms();
                    db.write_tx(|tx| consume_verified_join_add(tx, cid, recovery_request_id, ts))?;
                }
                Ok((1, false, None))
            }
            // A competing device fulfilled first or the epoch moved: for generation-scoped
            // `joinAdd`, tell the outer sequential loop to catch up entries and retry.
            Err(e) if is_terminal_refusal(&e) => {
                Ok((0, authorization["recoveryKind"] == "joinAdd", None))
            }
            Err(e) => Err(e),
        }
    }
}

struct LeafRecoverySelectionContext<'a> {
    cid: &'a str,
    prior_coords: &'a Value,
    prior_generation: i64,
    leaves: &'a [(String, String)],
    leaves_with_keys: &'a [(String, String, [u8; 32])],
    roster: Option<&'a Value>,
    invite_links: &'a VerifiedInviteLinkTable,
    acceptance: Option<&'a Value>,
}

struct LeafRecoveryFulfillmentTarget<'a> {
    cid: &'a str,
    convo: ConversationRow,
    convo_uuid: uuid::Uuid,
    prior_coords: Value,
    roster: Option<Value>,
    resp: Value,
}

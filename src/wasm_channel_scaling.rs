//! Browser WASM Wave 2 Scalable MLS Channels (`Task W2-4` / `Spec §6.2–§6.5`).
//!
//! Exposes and wires all Wave 2 scaling algorithms and `WasmMlsClient` methods in parity with
//! native `catbird_mls` (`bb50d6c6300d`):
//! - Out-of-band `blue.catbird.chat.getRatchetTree` fetch with fail-closed OpenMLS `O8` tree-hash
//!   verification
//! - Paginated `blue.catbird.chat.getConversationRoster` with automatic `409 SnapshotChanged`
//!   restart and constant-time 32-byte `rosterHash` (`CATBIRD-CHAT-ROSTER-HASH-V1\0`) verification
//! - Split batched membership fulfillment (`signedBatchMembershipFulfillment`, 1..=64 items,
//!   strictly separating `joinAdd` batches from `add`/`replace`/`leave` batches — `D-2`/`O13`),
//!   deterministic-jitter committer spreading (`0..=3,000 ms` >10 leaves), mandatory §5.5 OD-1A
//!   workspace membership check, compact `0xFF01` `rosterHash`, and `use_ratchet_tree_extension(false)`
//! - Channel tree healing (24h jittered join self-update + >128-ct blank-subtree hash lottery) and
//!   relaxed active-sender PCS (≥500 sent msgs or ≥14d while actively posting)
//! - Scheduled `D-1` background verification backlog (bounded 5-way concurrency, recent senders
//!   first, `ChannelVerificationProgress`, `O12` quarantine records)
//! - 60-day dormant leaf listing & batch cleanup, 100-denial invite-link auto-rotation, and
//!   per-channel push notification modes (`all | mentions | muted`, default `mentions` >50 members).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use futures_util::stream::{self, StreamExt};
use openmls::prelude::*;
use openmls::treesync::RatchetTreeIn;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use serde_json::{json, Value};
use subtle::ConstantTimeEq as _;
use tls_codec::Deserialize as TlsDeserialize;
use wasm_bindgen::prelude::*;

use catbird_mls::chat_v2::transcript::SignedMutationKind;
use catbird_mls::client::channel_scaling::{
    self, BatchRecoveryKind, ChannelD1LeafStatus, ChannelD1QuarantineRecord,
    ChannelD1VerificationState, ChannelNotificationMode, ChannelRosterLeaf,
    ChannelRosterParticipant, ChannelVerificationProgress, PaginatedRosterPage,
    PendingLeaveCandidate, PendingRecoveryCandidate, PlannedMembershipBatch,
};
use catbird_mls::client::{chat_wire, CreateInviteLinkInput, InviteLinkInfo};
use catbird_mls::storage::driver_wasm::WasmSqlBackend;
use catbird_mls::storage::{KvWriteOverlay, OpenMlsKvProvider, OpenMlsKvStorage};
use catbird_mls::MLSError;

use crate::sqlite_conn::SqliteConn;
use crate::wasm_client::{mls_to_js_err, now_ms, WasmMlsClient};
use crate::wasm_client_mutations::{
    build_commit_transition_envelope, stage_mls_commit_in_overlay, CommitEnvelopeParams,
    CommitStageContext, CommitTransitionSpec,
};
use crate::wasm_client_sync::{
    is_removal_refusal, refusal_code, send_bounded_http, stored_invite_links, stored_roster,
    AdmissionProofCheck, SyncSessionContext,
};
use crate::wasm_util::{require_uuid_v4 as uuid_v4, to_js_val};

/// Maximum binary TLS `RatchetTree` payload accepted from `blue.catbird.chat.getRatchetTree`
/// (`MAX_PUBLIC_GROUP_SNAPSHOT_BYTES = 32 MiB`, `Spec §6.2 #1`).
const MAX_OOB_RATCHET_TREE_BYTES: usize = 32 * 1024 * 1024;

// ═══════════════════════════════════════════════════════════════════════════
// Pure Top-Level `#[wasm_bindgen]` Wave 2 Scaling Helpers
// ═══════════════════════════════════════════════════════════════════════════

/// Default per-channel notification mode for `member_count` logical members (`Spec §6.5`):
/// `"mentions"` when `member_count > 50`, else `"all"`.
#[wasm_bindgen(js_name = defaultChannelNotificationMode)]
pub fn default_channel_notification_mode_js(member_count: u32) -> String {
    ChannelNotificationMode::default_for_channel_member_count(member_count)
        .as_wire_str()
        .to_owned()
}

/// Compute the canonical 32-byte `rosterHash` (`CATBIRD-CHAT-ROSTER-HASH-V1\0`) over an array of
/// `ChannelRosterParticipant` objects (`Spec §6.2 #1`, `§6.4 #1`).
#[wasm_bindgen(js_name = computeCanonicalRosterHash)]
pub fn compute_canonical_roster_hash_js(participants_js: JsValue) -> Result<Vec<u8>, JsValue> {
    let participants: Vec<ChannelRosterParticipant> =
        serde_wasm_bindgen::from_value(participants_js)
            .map_err(|e| JsValue::from_str(&format!("invalid participants array: {e}")))?;
    let hash =
        channel_scaling::compute_canonical_roster_hash(&participants).map_err(mls_to_js_err)?;
    Ok(hash.to_vec())
}

/// Validate that a `signedBatchMembershipFulfillment` recovery batch obeys `D-2`/`O13`:
/// never mixes `joinAdd` with same-DID sibling `add`/`replace`.
#[wasm_bindgen(js_name = validateBatchComposition)]
pub fn validate_batch_composition_js(kinds_js: JsValue) -> Result<(), JsValue> {
    let raw_kinds: Vec<String> = serde_wasm_bindgen::from_value(kinds_js)
        .map_err(|e| JsValue::from_str(&format!("invalid batch kinds array: {e}")))?;
    let mut parsed = Vec::with_capacity(raw_kinds.len());
    for raw in &raw_kinds {
        let kind = BatchRecoveryKind::parse(raw)
            .ok_or_else(|| JsValue::from_str(&format!("unknown batch recovery kind `{raw}`")))?;
        parsed.push(kind);
    }
    channel_scaling::validate_batch_composition(&parsed).map_err(mls_to_js_err)
}

/// Deterministic-jitter committer delay (ms) for a channel at `(conversationId, epoch, deviceId)`
/// (`0 ms` for `<= 10` leaves, `0..=3,000 ms` for `> 10` leaves, zero desktop/daemon priority).
#[wasm_bindgen(js_name = computeCommitterJitterDelayMs)]
pub fn compute_committer_jitter_delay_ms_js(
    conversation_id: String,
    epoch: u64,
    device_id: String,
    active_leaf_count: usize,
) -> u64 {
    channel_scaling::compute_committer_jitter_delay_ms(
        &conversation_id,
        epoch,
        &device_id,
        active_leaf_count,
    )
}

/// Evaluate relaxed active-sender PCS self-update cadence on `channel` (`Spec §6.3 #5`):
/// returns `true` iff `own_sent_since_update > 0` and either `own_sent_since_update >= 500` or
/// `now_ms - last_path_update_ms >= 14 days`. Passive lurkers (`0` sent) always return `false`.
#[wasm_bindgen(js_name = shouldRunChannelPcsSelfUpdate)]
pub fn should_run_channel_pcs_self_update_js(
    own_sent_since_update: u64,
    last_path_update_ms: f64,
    now_ms_val: f64,
) -> bool {
    channel_scaling::should_run_channel_pcs_self_update(
        own_sent_since_update,
        last_path_update_ms as i64,
        now_ms_val as i64,
        channel_scaling::CHANNEL_PCS_MAX_SENT_MESSAGES,
        channel_scaling::CHANNEL_PCS_MAX_ACTIVE_AGE_MS,
    )
}

// ═══════════════════════════════════════════════════════════════════════════
// Internal `WasmMlsClient` Wave 2 Scaling Implementations
// ═══════════════════════════════════════════════════════════════════════════

/// What a Welcome into a channel has to tell its joiners.
pub(crate) struct ChannelWelcomeContext<'a> {
    pub(crate) cid: &'a str,
    pub(crate) generation: i64,
    pub(crate) next_epoch: u64,
    /// The verified roster the joiners enter.
    pub(crate) roster: Option<&'a Value>,
    pub(crate) has_join_add: bool,
    pub(crate) has_sibling_add_or_replace: bool,
}

/// GroupInfo extensions of a Commit that adds leaves to a channel: the compact `0xFF01`
/// attestation with the roster hash and era, and the `0xFF03` history keys the joiners may have.
/// The era travels only beside the roster hash, so without a verified roster nobody is added: the
/// joiner would still get history keys, with nothing to check them against.
pub(crate) fn channel_welcome_extensions(
    backend: &SqliteConn,
    ctx: &ChannelWelcomeContext<'_>,
) -> Result<Vec<Extension>, MLSError> {
    let ChannelWelcomeContext {
        cid, generation, ..
    } = *ctx;
    let roster = ctx.roster.ok_or_else(|| {
        MLSError::InvalidState(format!(
            "channel {cid} has no verified roster to attest for a joiner"
        ))
    })?;
    let (era, history_keys) =
        crate::wasm_channel_archive::build_channel_welcome_extensions_backend(
            backend,
            cid,
            generation.max(0) as u64,
            ctx.next_epoch,
            ctx.has_join_add,
            ctx.has_sibling_add_or_replace,
            now_ms().max(0) as u64,
        )?;
    let mut extensions = vec![
        chat_wire::recovery_attestation_extension_compact_with_channel_era(
            cid,
            generation,
            &channel_scaling::compute_canonical_roster_hash_from_roster_value(roster)?,
            crate::wasm_archive_policy::current_enabled(backend, cid)?,
            Some(&stored_invite_links(backend, cid)?.active_sorted()),
            Some(serde_json::to_value(era)?),
        )?,
    ];
    extensions.extend(history_keys.map(chat_wire::history_keyring_transfer_extension));
    Ok(extensions)
}

pub(crate) fn roster_matches_hash(roster: &Value, expected: &[u8]) -> bool {
    channel_scaling::compute_canonical_roster_hash_from_roster_value(roster)
        .is_ok_and(|hash| hash.as_slice().ct_eq(expected).unwrap_u8() == 1)
}

fn active_member_row() -> Value {
    json!({ "role": "member", "status": "active" })
}

/// `roster` with exactly `dids` in it, whoever it lacks as an active member.
pub(crate) fn roster_with_exact_members(roster: &Value, dids: &BTreeSet<String>) -> Value {
    let rows = dids.iter().map(|did| {
        let row = roster.get(did).cloned().unwrap_or_else(active_member_row);
        (did.clone(), row)
    });
    Value::Object(rows.collect())
}

/// `roster` as it was before `entries`, as far as they tell: those they add leave again and those
/// they remove return. Also returns the members of the Welcome whose earlier role stays unknown.
pub(crate) fn roster_before_entries(
    roster: &Value,
    entries: &[Value],
    welcome_dids: &BTreeSet<String>,
) -> (Value, BTreeSet<String>) {
    let mut rows = roster.as_object().cloned().unwrap_or_default();
    let mut unknown_roles = BTreeSet::new();
    let changes = |name: &str| {
        let pointer = format!("/signedRequest/body/manifest/{name}");
        entries
            .iter()
            .filter_map(move |entry| entry.pointer(&pointer)?.as_array())
            .flatten()
            .filter_map(|change| Some((change["$type"].as_str()?, change["userDid"].as_str()?)))
            .collect::<Vec<_>>()
    };
    for (change, did) in changes("participantChanges") {
        let in_welcome = welcome_dids.contains(did);
        let changes_role = ["#changeRole", "#changeParticipantRole", "#setRole"]
            .iter()
            .any(|kind| change.ends_with(kind));
        if change.ends_with("#addParticipant") && !in_welcome {
            rows.remove(did);
        } else if changes_role && in_welcome {
            unknown_roles.insert(did.to_owned());
        }
    }
    for (change, did) in changes("leafChanges") {
        if change.ends_with("#addLeafByRecovery") && !welcome_dids.contains(did) {
            rows.remove(did);
        }
    }
    for did in welcome_dids {
        if !rows.contains_key(did) {
            rows.insert(did.clone(), active_member_row());
            unknown_roles.insert(did.clone());
        }
    }
    (Value::Object(rows), unknown_roles)
}

/// `roster`, with the roles of `unknown_roles` that make it hash to `expected`; `None` when no
/// assignment does, or when there are too many to try.
pub(crate) fn roster_with_attested_roles(
    roster: Value,
    unknown_roles: &BTreeSet<String>,
    expected: &[u8],
) -> Option<Value> {
    const ROLES: [&str; 3] = ["member", "moderator", "admin"];
    const MAX_UNKNOWN_ROLES: usize = 6;
    if roster_matches_hash(&roster, expected) {
        return Some(roster);
    }
    if unknown_roles.len() > MAX_UNKNOWN_ROLES {
        return None;
    }
    (0..ROLES.len().pow(unknown_roles.len() as u32)).find_map(|assignment| {
        let mut candidate = roster.clone();
        let mut rest = assignment;
        for did in unknown_roles {
            candidate[did] = json!({ "role": ROLES[rest % ROLES.len()], "status": "active" });
            rest /= ROLES.len();
        }
        roster_matches_hash(&candidate, expected).then_some(candidate)
    })
}

fn is_snapshot_changed_error(err: &MLSError) -> bool {
    if matches!(err, MLSError::InvalidState(code) if code == "SnapshotChanged") {
        return true;
    }
    if refusal_code(err).as_deref() == Some("SnapshotChanged") {
        return true;
    }
    err.to_string().contains("SnapshotChanged")
}

fn is_stale_coordinates_error(err: &MLSError) -> bool {
    matches!(
        refusal_code(err).as_deref(),
        Some("StaleCoordinates" | "StaleStateVersion")
    ) || err.to_string().contains("StaleCoordinates")
}

impl WasmMlsClient {
    /// Signed GET returning raw binary bytes (used for out-of-band binary TLS
    /// `blue.catbird.chat.getRatchetTree`, `Spec §6.2 #1`).
    pub(crate) async fn ds_signed_get_bytes(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        nsid: &str,
        query_pairs: &[(&str, &str)],
        signer: &SignatureKeyPair,
        max_bytes: usize,
    ) -> Result<Vec<u8>, MLSError> {
        let jwt = self.mint_ds_auth_token(session_token, nsid).await?;
        let canonical_query = chat_wire::canonical_query_string(query_pairs);
        let url = if canonical_query.is_empty() {
            format!("{}/xrpc/{nsid}", self.ds_base())
        } else {
            format!("{}/xrpc/{nsid}?{canonical_query}", self.ds_base())
        };
        let headers = chat_wire::build_chat_read_headers(
            nsid,
            &canonical_query,
            &self.account_did,
            canonical_dev_id,
            signer,
            now_ms(),
        )?;
        let mut req = self.http.get(&url).bearer_auth(&jwt);
        for h in &headers {
            req = req.header(&h.name, &h.value);
        }
        let out = send_bounded_http(
            req,
            max_bytes,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("GET {nsid} failed: {e}")))?;
        if !(200..300).contains(&out.status) {
            return Err(MLSError::Internal(format!(
                "GET {nsid} returned HTTP {}: {}",
                out.status,
                String::from_utf8_lossy(&out.body)
            )));
        }
        if out.body.is_empty() {
            return Err(MLSError::Internal(format!(
                "GET {nsid} returned empty binary response body"
            )));
        }
        Ok(out.body)
    }

    /// Fetch and TLS-deserialize an out-of-band `RatchetTree` from
    /// `blue.catbird.chat.getRatchetTree` (`Spec §6.2 #1`). OpenMLS verifies
    /// `tree_hash(fetched) == GroupContext.tree_hash` fail-closed before installing (`O8`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn fetch_out_of_band_ratchet_tree(
        &self,
        session_token: &str,
        conversation_id: &str,
        generation: i64,
        epoch: u64,
        tree_hash: &[u8],
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<RatchetTreeIn, MLSError> {
        let gen_str = generation.to_string();
        let epoch_str = epoch.to_string();
        let tree_hash_hex = hex::encode(tree_hash);
        let raw = self
            .ds_signed_get_bytes(
                session_token,
                canonical_dev_id,
                "blue.catbird.chat.getRatchetTree",
                &[
                    ("actorDeviceId", canonical_dev_id),
                    ("conversationId", conversation_id),
                    ("epoch", &epoch_str),
                    ("generation", &gen_str),
                    ("treeHash", &tree_hash_hex),
                ],
                signer,
                MAX_OOB_RATCHET_TREE_BYTES,
            )
            .await?;
        RatchetTreeIn::tls_deserialize_exact(&raw).map_err(|e| {
            MLSError::Cryptography(format!(
                "O8: invalid out-of-band RatchetTree TLS bytes from getRatchetTree: {e:?}"
            ))
        })
    }

    /// Bearer service-auth GET returning JSON (used for `blue.catbird.chat.getConversationPushLevel`).
    async fn ds_auth_get_json(
        &self,
        session_token: &str,
        nsid: &str,
        query_pairs: &[(&str, &str)],
    ) -> Result<Value, MLSError> {
        let jwt = self.mint_ds_auth_token(session_token, nsid).await?;
        let canonical_query = chat_wire::canonical_query_string(query_pairs);
        let url = if canonical_query.is_empty() {
            format!("{}/xrpc/{nsid}", self.ds_base())
        } else {
            format!("{}/xrpc/{nsid}?{canonical_query}", self.ds_base())
        };
        let out = send_bounded_http(
            self.http
                .get(&url)
                .bearer_auth(&jwt)
                .header("Accept", "application/json"),
            crate::security_policy::MAX_PUBLIC_API_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("GET {nsid} failed: {e}")))?;
        if !(200..300).contains(&out.status) {
            return Err(MLSError::Internal(format!(
                "GET {nsid} returned HTTP {}: {}",
                out.status,
                String::from_utf8_lossy(&out.body)
            )));
        }
        serde_json::from_slice(&out.body)
            .map_err(|e| MLSError::Internal(format!("parse {nsid} JSON: {e}")))
    }

    /// Fetch one snapshot-committed page from `blue.catbird.chat.getConversationRoster`
    /// (`Spec §6.4 #1`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn get_conversation_roster_page_with_signer(
        &self,
        session_token: &str,
        cid: &str,
        cursor: Option<&str>,
        limit: Option<u32>,
        roster_version: Option<i64>,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<PaginatedRosterPage, MLSError> {
        let mut owned_params: Vec<(&str, String)> = vec![
            ("actorDeviceId", canonical_dev_id.to_owned()),
            ("conversationId", cid.to_owned()),
        ];
        if let Some(c) = cursor.filter(|s| !s.trim().is_empty()) {
            owned_params.push(("cursor", c.to_owned()));
        }
        if let Some(lim) = limit {
            owned_params.push(("limit", lim.clamp(1, 100).to_string()));
        }
        if let Some(ver) = roster_version {
            owned_params.push(("rosterVersion", ver.to_string()));
        }
        let param_refs: Vec<(&str, &str)> =
            owned_params.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = match self
            .ds_signed_get(
                session_token,
                canonical_dev_id,
                "blue.catbird.chat.getConversationRoster",
                &param_refs,
                signer,
            )
            .await
        {
            Ok(val) => val,
            Err(err) if is_snapshot_changed_error(&err) => {
                return Err(MLSError::InvalidState("SnapshotChanged".into()));
            }
            Err(err) => return Err(err),
        };

        let resp_cid = resp["conversationId"].as_str().unwrap_or(cid).to_owned();
        if resp_cid != cid {
            return Err(MLSError::Cryptography(format!(
                "getConversationRoster conversationId mismatch: expected {cid}, got {resp_cid}"
            )));
        }
        let rv = resp["rosterVersion"].as_i64().ok_or_else(|| {
            MLSError::Cryptography("getConversationRoster missing rosterVersion".into())
        })?;
        let roster_hash = chat_wire::json_bytes(resp.get("rosterHash").ok_or_else(|| {
            MLSError::Cryptography("getConversationRoster missing rosterHash".into())
        })?)?;
        if roster_hash.len() != 32 {
            return Err(MLSError::Cryptography(format!(
                "getConversationRoster rosterHash must be 32 bytes (got {})",
                roster_hash.len()
            )));
        }
        let member_count = resp["memberCount"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let leaf_count = resp["leafCount"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);

        let mut participants = Vec::new();
        for p in resp["participants"].as_array().into_iter().flatten() {
            let user_did = p["userDid"].as_str().ok_or_else(|| {
                MLSError::Cryptography("getConversationRoster participant missing userDid".into())
            })?;
            let role = p["role"].as_str().unwrap_or("member");
            let status = p["status"].as_str().unwrap_or("active");
            let p_leaf_count = p["leafCount"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let prov = p.get("invitationProvenance").filter(|v| v.is_object());
            participants.push(ChannelRosterParticipant {
                user_did: user_did.to_owned(),
                role: role.to_owned(),
                status: status.to_owned(),
                leaf_count: p_leaf_count,
                invitation_transition_id: prov
                    .and_then(|pr| pr["invitationTransitionId"].as_str())
                    .map(str::to_owned),
                invited_by_did: prov
                    .and_then(|pr| pr["invitedByDid"].as_str())
                    .map(str::to_owned),
                invited_by_device_id: prov
                    .and_then(|pr| pr["invitedByDeviceId"].as_str())
                    .map(str::to_owned),
            });
        }

        let mut leaves = Vec::new();
        for leaf in resp["leaves"].as_array().into_iter().flatten() {
            let Some(user_did) = leaf["userDid"].as_str() else {
                continue;
            };
            let Some(device_id) = leaf["deviceId"].as_str() else {
                continue;
            };
            let device_status = leaf
                .get("deviceStatus")
                .or_else(|| leaf.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("active");
            let is_dormant = device_status.eq_ignore_ascii_case("dormant")
                || leaf
                    .get("dormant")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            leaves.push(ChannelRosterLeaf {
                user_did: user_did.to_owned(),
                device_id: device_id.to_owned(),
                leaf_origin: leaf["leafOrigin"].as_str().unwrap_or("member").to_owned(),
                key_id: leaf["keyId"].as_str().unwrap_or_default().to_owned(),
                device_status: device_status.to_owned(),
                is_dormant,
            });
        }

        let next_cursor = resp
            .get("cursor")
            .or_else(|| resp.get("nextCursor"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let ts = now_ms();
        if let Ok(db) = self.require_db_mls() {
            let _ = db.write_tx(|tx| {
                if member_count > 0 {
                    tx.put_account_meta(
                        &channel_scaling::channel_member_count_key(cid),
                        &member_count.to_string(),
                        ts,
                    )?;
                }
                if leaf_count > 0 {
                    tx.put_account_meta(
                        &channel_scaling::channel_leaf_count_key(cid),
                        &leaf_count.to_string(),
                        ts,
                    )?;
                }
                Ok(())
            });
        }

        Ok(PaginatedRosterPage {
            conversation_id: cid.to_owned(),
            roster_version: rv,
            roster_hash,
            member_count,
            leaf_count,
            participants,
            leaves,
            next_cursor,
        })
    }

    /// Paginate `blue.catbird.chat.getConversationRoster` to completion with automatic
    /// `409 SnapshotChanged` restart and canonical 32-byte `rosterHash` verification (`Spec §6.4 #1`).
    pub(crate) async fn fetch_complete_conversation_roster_with_signer(
        &self,
        session_token: &str,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
    ) -> Result<PaginatedRosterPage, MLSError> {
        for _restart in 0..channel_scaling::MAX_ROSTER_SNAPSHOT_RESTARTS {
            let mut cursor: Option<String> = None;
            let mut pinned_version: Option<i64> = None;
            let mut expected_hash: Option<Vec<u8>> = None;
            let mut member_count: u32 = 0;
            let mut leaf_count: u32 = 0;
            let mut all_participants = Vec::new();
            let mut all_leaves = Vec::new();
            let mut restarted = false;

            for _page_idx in 0..channel_scaling::MAX_ROSTER_PAGES {
                let page = match self
                    .get_conversation_roster_page_with_signer(
                        session_token,
                        cid,
                        cursor.as_deref(),
                        Some(100),
                        pinned_version,
                        canonical_dev_id,
                        signer,
                    )
                    .await
                {
                    Ok(p) => p,
                    Err(err) if is_snapshot_changed_error(&err) => {
                        restarted = true;
                        break;
                    }
                    Err(e) => return Err(e),
                };

                if let Some(prev_ver) = pinned_version {
                    if page.roster_version != prev_ver {
                        return Err(MLSError::Cryptography(format!(
                            "getConversationRoster changed rosterVersion mid-pagination ({prev_ver} -> {}) without 409 SnapshotChanged",
                            page.roster_version
                        )));
                    }
                } else {
                    pinned_version = Some(page.roster_version);
                }
                if let Some(ref prev_hash) = expected_hash {
                    if prev_hash.as_slice().ct_eq(&page.roster_hash).unwrap_u8() != 1 {
                        return Err(MLSError::Cryptography(
                            "getConversationRoster rosterHash changed mid-pagination".into(),
                        ));
                    }
                } else {
                    expected_hash = Some(page.roster_hash.clone());
                }

                member_count = member_count.max(page.member_count);
                leaf_count = leaf_count.max(page.leaf_count);
                all_participants.extend(page.participants);
                all_leaves.extend(page.leaves);

                match page.next_cursor {
                    Some(next) => {
                        if cursor.as_deref() == Some(next.as_str()) {
                            return Err(MLSError::Cryptography(
                                "getConversationRoster pagination cursor did not advance".into(),
                            ));
                        }
                        cursor = Some(next);
                    }
                    None => {
                        let expected_hash_bytes = expected_hash.ok_or_else(|| {
                            MLSError::Cryptography("getConversationRoster missing hash".into())
                        })?;
                        let computed =
                            channel_scaling::compute_canonical_roster_hash(&all_participants)?;
                        if expected_hash_bytes.as_slice().ct_eq(&computed).unwrap_u8() != 1 {
                            return Err(MLSError::Cryptography(
                                "O8: getConversationRoster pages do not match declared rosterHash"
                                    .into(),
                            ));
                        }
                        return Ok(PaginatedRosterPage {
                            conversation_id: cid.to_owned(),
                            roster_version: pinned_version.unwrap_or(0),
                            roster_hash: expected_hash_bytes,
                            member_count: member_count.max(all_participants.len() as u32),
                            leaf_count: leaf_count.max(all_leaves.len() as u32),
                            participants: all_participants,
                            leaves: all_leaves,
                            next_cursor: None,
                        });
                    }
                }
            }

            if !restarted {
                return Err(MLSError::Cryptography(
                    "getConversationRoster exceeded maximum page cap".into(),
                ));
            }
        }

        Err(MLSError::InvalidState(
            "SnapshotChanged: roster kept changing across maximum restarts".into(),
        ))
    }

    /// Return `true` when `getConversationState`'s `state` payload carries a truncated roster
    /// (`rosterTruncated: true` or `memberCount > participants.len()`).
    pub(crate) fn state_roster_is_truncated(state: &Value) -> bool {
        if state.get("rosterTruncated").and_then(Value::as_bool) == Some(true) {
            return true;
        }
        let shown = state
            .get("participants")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        state
            .get("memberCount")
            .and_then(Value::as_u64)
            .is_some_and(|mc| (mc as usize) > shown)
    }

    /// Resolve full participant array for a `getConversationState` payload, paginating
    /// `getConversationRoster` when `rosterTruncated: true`.
    pub(crate) async fn state_participants_json_full(
        &self,
        session_token: &str,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        state: &Value,
    ) -> Result<Vec<Value>, MLSError> {
        if !Self::state_roster_is_truncated(state) {
            return state
                .get("participants")
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(|| {
                    MLSError::Cryptography("getConversationState missing participants".into())
                });
        }
        let full = self
            .fetch_complete_conversation_roster_with_signer(
                session_token,
                cid,
                canonical_dev_id,
                signer,
            )
            .await?;
        let mut participants = full.participants;
        participants.sort_by(|a, b| a.user_did.as_bytes().cmp(b.user_did.as_bytes()));
        participants.dedup_by(|a, b| a.user_did == b.user_did);
        Ok(participants
            .into_iter()
            .map(|p| {
                let mut row = json!({
                    "userDid": p.user_did,
                    "role": p.role,
                    "status": p.status,
                    "leafCount": p.leaf_count,
                });
                if p.status == "pending" {
                    if let (Some(tid), Some(by_did), Some(by_dev)) = (
                        p.invitation_transition_id.as_deref(),
                        p.invited_by_did.as_deref(),
                        p.invited_by_device_id.as_deref(),
                    ) {
                        row["invitationProvenance"] = json!({
                            "invitationTransitionId": tid,
                            "invitedByDid": by_did,
                            "invitedByDeviceId": by_dev,
                        });
                    }
                }
                row
            })
            .collect())
    }

    /// Return current live leaves `(did, device_id, sig_key_bytes)` for `cid`.
    fn live_leaves_with_bytes(
        &self,
        cid: &str,
    ) -> Result<Vec<(String, String, Vec<u8>)>, MLSError> {
        let db = self.require_db_mls()?;
        let Some(convo) = db.backend().get_conversation(cid)? else {
            return Ok(Vec::new());
        };
        let roster = self.cached_epoch_roster(&convo.group_id, convo.epoch)?;
        Ok(roster
            .leaves_with_keys
            .into_iter()
            .map(|(d, dev, pk)| (d, dev, pk.to_vec()))
            .collect())
    }

    /// Return live `D-1` background verification progress for a channel (`Spec §6.4 #4`).
    pub(crate) fn get_channel_verification_progress_impl(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelVerificationProgress, MLSError> {
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let db = self.require_db_mls()?;
        let d1_key = channel_scaling::channel_d1_state_key(&cid);
        let mut state: ChannelD1VerificationState = db
            .backend()
            .get_account_meta(&d1_key)?
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        let live_leaves = self.live_leaves_with_bytes(&cid)?;
        if !live_leaves.is_empty() {
            state.sync_with_live_leaves(&live_leaves, now_ms());
        }
        Ok(state.to_progress(&cid))
    }

    /// Advance the bounded 5-way background `D-1` verification backlog for a channel, prioritizing
    /// recently active senders first and verifying silent pre-join leaves (`Spec §6.4 #4`).
    pub(crate) async fn advance_channel_d1_verification_backlog_impl(
        &self,
        conversation_id: &str,
        max_dids: Option<u32>,
    ) -> Result<ChannelVerificationProgress, MLSError> {
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let ts = now_ms();
        let batch_cap = max_dids
            .map(|v| (v as usize).max(1))
            .unwrap_or(channel_scaling::CHANNEL_D1_BACKLOG_CONCURRENCY);

        let (mut d1_state, pending_dids) = {
            let db = self.require_db_mls()?;
            let d1_key = channel_scaling::channel_d1_state_key(&cid);
            let mut state: ChannelD1VerificationState = db
                .backend()
                .get_account_meta(&d1_key)?
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default();
            let live_leaves = self.live_leaves_with_bytes(&cid)?;
            if !live_leaves.is_empty() {
                state.sync_with_live_leaves(&live_leaves, ts);
            }
            let mut recent_sender_seq: BTreeMap<String, i64> = BTreeMap::new();
            if let Ok(rows) = db.backend().query_text(
                "SELECT sender_did, CAST(MAX(seq) AS TEXT) FROM messages \
                 WHERE conversation_id = ?1 GROUP BY sender_did",
                &[(1, cid.as_str())],
                2,
            ) {
                for row in rows {
                    if let (Some(Some(did)), Some(Some(seq_str))) = (row.first(), row.get(1)) {
                        if let Ok(max_seq) = seq_str.parse::<i64>() {
                            recent_sender_seq.insert(did.clone(), max_seq);
                        }
                    }
                }
            }
            let next_dids = state.prioritized_pending_dids(&recent_sender_seq, batch_cap);
            (state, next_dids)
        };

        if pending_dids.is_empty() {
            let progress = d1_state.to_progress(&cid);
            let serialized = serde_json::to_string(&d1_state)?;
            let _ = self.require_db_mls()?.write_tx(|tx| {
                tx.put_account_meta(
                    &channel_scaling::channel_d1_state_key(&cid),
                    &serialized,
                    ts,
                )
            });
            return Ok(progress);
        }

        let (session_token, _) = self.require_live_session()?;
        let session_token_str = session_token.to_string();

        // Strictly outside SQLite write tx (`I6`), bounded to 5 concurrent PDS proofs.
        let results: Vec<(String, Result<Vec<(String, Vec<u8>)>, MLSError>)> =
            stream::iter(pending_dids.into_iter().map(|did| {
                let tok = session_token_str.clone();
                async move {
                    let res = self.verify_peer_device_keys_via_pds(&tok, &did).await;
                    (did, res)
                }
            }))
            .buffer_unordered(channel_scaling::CHANNEL_D1_BACKLOG_CONCURRENCY)
            .collect()
            .await;

        let verify_now_ms = now_ms();
        for (did, res) in results {
            let (authorized_keys, authoritative_failure): (Vec<(String, Vec<u8>)>, Option<String>) =
                match res {
                    Ok(keys) => (keys, None),
                    Err(MLSError::InsufficientPermissions { operation: reason })
                    | Err(MLSError::Cryptography(reason)) => (Vec::new(), Some(reason)),
                    Err(_) => {
                        // Transient PDS error: keep leaves `Pending` so `fullyVerified` stays
                        // `false` and a later pass retries.
                        continue;
                    }
                };
            for rec in d1_state.leaves.values_mut() {
                if rec.did != did {
                    continue;
                }
                let matched_active = authorized_keys.iter().any(|(dev_id, pk)| {
                    dev_id == &rec.device_id
                        && hex::encode(pk).eq_ignore_ascii_case(&rec.signature_key_hex)
                });
                if matched_active {
                    rec.status = ChannelD1LeafStatus::Verified;
                } else {
                    let detail = authoritative_failure
                        .as_deref()
                        .unwrap_or("absent or conflicting with PDS blue.catbird.chat.device");
                    rec.status = ChannelD1LeafStatus::Failed {
                        reason: format!(
                            "O12: silent/pre-join leaf {}#{} failed D-1 verification: {detail}",
                            rec.did, rec.device_id
                        ),
                    };
                }
                rec.updated_at_ms = verify_now_ms;
            }
        }

        let progress = d1_state.to_progress(&cid);
        let serialized = serde_json::to_string(&d1_state)?;
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &channel_scaling::channel_d1_state_key(&cid),
                &serialized,
                verify_now_ms,
            )
        })?;
        Ok(progress)
    }

    /// Return all `O12` quarantined inbound channel message records ordered by sequence number.
    pub(crate) fn list_channel_d1_quarantined_entries_impl(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<ChannelD1QuarantineRecord>, MLSError> {
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let db = self.require_db_mls()?;
        let prefix = channel_scaling::channel_d1_quarantine_prefix(&cid);
        let rows = db.backend().list_account_meta_prefix(&prefix)?;
        let mut out = Vec::with_capacity(rows.len());
        for (_, raw) in rows {
            if let Ok(rec) = serde_json::from_str::<ChannelD1QuarantineRecord>(&raw) {
                out.push(rec);
            }
        }
        out.sort_by_key(|r| r.seq);
        Ok(out)
    }

    /// Return effective per-channel push notification mode (`all | mentions | muted`),
    /// defaulting to `mentions` when the channel has `> 50` members (`Spec §6.5`, `OQ-7`).
    pub(crate) fn get_channel_notification_mode_impl(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelNotificationMode, MLSError> {
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let db = self.require_db_mls()?;
        if let Some(raw) = db
            .backend()
            .get_account_meta(&channel_scaling::channel_notification_mode_key(&cid))?
        {
            return ChannelNotificationMode::from_wire_str(&raw);
        }
        let member_count = db
            .backend()
            .get_account_meta(&channel_scaling::channel_member_count_key(&cid))?
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or_else(|| {
                db.backend()
                    .get_account_meta(&chat_wire::conversation_roster_key(&cid))
                    .ok()
                    .flatten()
                    .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                    .and_then(|v| v.as_object().map(|m| m.len() as u32))
                    .unwrap_or(0)
            });
        Ok(ChannelNotificationMode::default_for_channel_member_count(
            member_count,
        ))
    }

    /// Update this device's push notification mode (`all | mentions | muted`), calling
    /// `POST /xrpc/blue.catbird.chat.setConversationPushLevel` when enrolled and caching locally.
    pub(crate) async fn set_channel_notification_mode_impl(
        &self,
        conversation_id: &str,
        mode: ChannelNotificationMode,
    ) -> Result<ChannelNotificationMode, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let is_enrolled = self
            .require_db_mls()?
            .backend()
            .get_labyrinth_state("device_signer_json")?
            .is_some();
        if is_enrolled {
            if let Ok((session_token, canonical_dev_id)) = self.require_live_session() {
                let body = serde_json::to_vec(&json!({
                    "conversationId": cid,
                    "deviceId": canonical_dev_id,
                    "level": mode.as_wire_str(),
                }))
                .map_err(|e| MLSError::Internal(format!("encode setConversationPushLevel: {e}")))?;
                self.ds_post_json(
                    &session_token,
                    "blue.catbird.chat.setConversationPushLevel",
                    body,
                )
                .await?;
            }
        }
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &channel_scaling::channel_notification_mode_key(&cid),
                mode.as_wire_str(),
                ts,
            )
        })?;
        Ok(mode)
    }

    /// Fetch this device's push notification mode from
    /// `GET /xrpc/blue.catbird.chat.getConversationPushLevel` and cache locally.
    pub(crate) async fn fetch_channel_notification_mode_impl(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelNotificationMode, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let parsed = self
            .ds_auth_get_json(
                &session_token,
                "blue.catbird.chat.getConversationPushLevel",
                &[
                    ("conversationId", cid.as_str()),
                    ("deviceId", canonical_dev_id.as_str()),
                ],
            )
            .await?;
        let mode = parsed["level"]
            .as_str()
            .ok_or_else(|| MLSError::Internal("getConversationPushLevel missing level".into()))
            .and_then(ChannelNotificationMode::from_wire_str)?;
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &channel_scaling::channel_notification_mode_key(&cid),
                mode.as_wire_str(),
                ts,
            )
        })?;
        Ok(mode)
    }

    /// Return all server-marked 60-day dormant leaves (`deviceStatus == "dormant"`) in a channel.
    pub(crate) async fn list_dormant_channel_leaves_impl(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<ChannelRosterLeaf>, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let roster = self
            .fetch_complete_conversation_roster_with_signer(
                &session_token,
                &cid,
                &canonical_dev_id,
                &signer,
            )
            .await?;
        Ok(roster
            .leaves
            .into_iter()
            .filter(|l| l.is_dormant || l.device_status.eq_ignore_ascii_case("dormant"))
            .collect())
    }

    /// Remove up to `max_removals` (clamped `1..=64`) 60-day dormant leaves from a channel in one
    /// `signedBatchMembershipFulfillment` Commit without removing any logical participant.
    pub(crate) async fn cleanup_dormant_channel_leaves_impl(
        &self,
        conversation_id: &str,
        max_removals: u32,
    ) -> Result<u32, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let _guard = self.room_sync.acquire(&cid).await;
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let roster = self
            .fetch_complete_conversation_roster_with_signer(
                &session_token,
                &cid,
                &canonical_dev_id,
                &signer,
            )
            .await?;
        let targets = channel_scaling::select_dormant_leaves_for_batch_cleanup(
            &roster.leaves,
            &self.account_did,
            &canonical_dev_id,
            max_removals as usize,
        );
        if targets.is_empty() {
            return Ok(0);
        }
        self.submit_batch_leaf_removals_only(
            &session_token,
            &cid,
            &canonical_dev_id,
            &signer,
            auth_gen,
            &targets,
        )
        .await
    }

    /// Submit a `signedBatchMembershipFulfillment` Commit removing specific device leaves only
    /// (`participantChanges: []`, zero Adds, no `welcomeBundle`).
    pub(crate) async fn submit_batch_leaf_removals_only(
        &self,
        session_token: &str,
        cid: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        targets: &[(String, String)],
    ) -> Result<u32, MLSError> {
        if targets.is_empty() {
            return Ok(0);
        }
        let convo_uuid = uuid_v4(cid, "conversation_id")?;
        let db = self.require_db_mls()?;
        let convo = db
            .backend()
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::group_not_found(cid))?;
        let prior_coords = self.load_or_build_conversation_coords(cid)?;
        let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let prior_epoch = prior_coords["epoch"].as_u64().unwrap_or(0);
        let prior_gen = prior_coords["generation"].as_i64().unwrap_or(0);
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;

        let target_set: BTreeSet<(String, String)> = targets.iter().cloned().collect();
        // A revoked device still holds the current era key. Unless each removed device is proved
        // to be registered still, this Commit signs an era roll.
        let target_dids: BTreeSet<&str> = targets.iter().map(|(did, _)| did.as_str()).collect();
        let registered: BTreeSet<(String, String)> = stream::iter(target_dids)
            .map(|did| async move {
                self.verify_peer_device_keys_via_pds(session_token, did)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(device, _)| (did.to_owned(), device))
                    .collect::<Vec<_>>()
            })
            .buffer_unordered(channel_scaling::CHANNEL_D1_BACKLOG_CONCURRENCY)
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .collect();
        let rolls_era = !target_set.is_subset(&registered);
        let transition_uuid = uuid::Uuid::new_v4();
        let transition_id = transition_uuid.to_string();

        let built = {
            let backend = db.backend();
            let overlay = KvWriteOverlay::new(backend.clone());
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
            let mut group =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    .ok_or_else(|| MLSError::group_not_found(cid))?;
            let mut matched: Vec<(String, String, LeafNodeIndex)> = Vec::new();
            for member in group.members() {
                if let Ok((did, dev)) = chat_wire::parse_scoped_credential_did_device(
                    member.credential.serialized_content(),
                ) {
                    if (did != self.account_did || dev != canonical_dev_id)
                        && target_set.contains(&(did.clone(), dev.clone()))
                    {
                        matched.push((did, dev, member.index));
                    }
                }
            }
            if matched.is_empty() {
                None
            } else {
                matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                let target_indices: Vec<LeafNodeIndex> = matched.iter().map(|m| m.2).collect();
                let removed_leaf_entries: Vec<Value> = matched
                    .iter()
                    .map(|(did, dev, _)| {
                        json!({
                            "$type": "blue.catbird.chat.defs#removeLeaf",
                            "userDid": did,
                            "deviceId": dev,
                        })
                    })
                    .collect();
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
                    backend,
                    &mut group,
                    &provider,
                    &stage_ctx,
                    |g, p| {
                        let (commit_msg, _, _) =
                            g.remove_members(p, signer, &target_indices).map_err(|e| {
                                MLSError::Cryptography(format!("batch remove_members: {e:?}"))
                            })?;
                        Ok((commit_msg, None))
                    },
                )?;
                drop(provider);
                let kv_batch = overlay.into_batch();
                Some((staged, kv_batch, removed_leaf_entries, matched.len() as u32))
            }
        };

        let Some((staged, kv_batch, removed_leaves, removed_count)) = built else {
            return Ok(0);
        };
        let manifest = json!({
            "participantChanges": [],
            "leafChanges": removed_leaves,
        });
        let (mut body, pending) = build_commit_transition_envelope(CommitEnvelopeParams {
            conversation_id: cid,
            transition_id,
            group_id: &convo.group_id,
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
                body_type: "blue.catbird.chat.defs#batchMembershipFulfillmentBody",
                signature_domain: "CATBIRD-CHAT-BATCH-MEMBERSHIP-FULFILL\0",
                manifest,
                leave_request_id: None,
                recovery_request_id: None,
                removed_participant_did: None,
            },
        })?;
        if rolls_era {
            body["eraRoll"] = json!(true);
        }
        match self
            .submit_own_commit(
                session_token,
                canonical_dev_id,
                auth_gen,
                signer,
                &body,
                pending,
            )
            .await
        {
            Ok(_) => Ok(removed_count),
            Err(err) if is_stale_coordinates_error(&err) => Ok(0),
            Err(err) => Err(err),
        }
    }

    /// Auto-rotate any active channel invite link whose `denied_did_hashes_after_created_seq`
    /// list has reached `>= 100` entries (`Spec §6.2 #2`).
    pub(crate) async fn auto_rotate_channel_invite_links_if_needed_impl(
        &self,
        conversation_id: &str,
    ) -> Result<Vec<InviteLinkInfo>, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let links_to_rotate = {
            let db = self.require_db_mls()?;
            let is_channel = db
                .backend()
                .get_account_meta(&crate::security_policy::conversation_kind_key(&cid))?
                .as_deref()
                == Some("channel");
            if !is_channel {
                Vec::new()
            } else {
                stored_invite_links(db.backend(), &cid)?.links_needing_denial_auto_rotation()
            }
        };
        let mut rotated = Vec::with_capacity(links_to_rotate.len());
        for link in links_to_rotate {
            let replacement = self
                .create_invite_link_impl(CreateInviteLinkInput {
                    conversation_id: cid.clone(),
                    mode: link.mode.into(),
                    allowed_dids: link.allowed_dids,
                    max_uses: link.max_uses.and_then(|v| u32::try_from(v).ok()),
                    expires_at: link.expires_at,
                    replace_invite_link_id: Some(link.invite_link_id),
                    preview_title: None,
                    preview_description: None,
                    inviter_handle: None,
                })
                .await?;
            rotated.push(replacement);
        }
        Ok(rotated)
    }

    /// Deterministic-jitter committer delay (ms) for this device in `conversation_id` at its
    /// current epoch (`0 ms` for `<= 10` leaves, `0..=3,000 ms` for `> 10` leaves).
    pub(crate) fn committer_fulfillment_delay_ms_impl(
        &self,
        conversation_id: &str,
    ) -> Result<u64, MLSError> {
        let cid = uuid_v4(conversation_id, "conversation_id")?
            .hyphenated()
            .to_string();
        let canonical_dev_id = self
            .canonical_uuid_v4_device_id()
            .ok_or_else(|| MLSError::invalid_input("device_id must be a UUIDv4"))?;
        let db = self.require_db_mls()?;
        let Some(convo) = db.backend().get_conversation(&cid)? else {
            return Ok(0);
        };
        let leaf_count = self
            .cached_epoch_roster(&convo.group_id, convo.epoch)?
            .leaves
            .len();
        Ok(channel_scaling::compute_committer_jitter_delay_ms(
            &cid,
            convo.epoch.max(0) as u64,
            &canonical_dev_id,
            leaf_count,
        ))
    }

    /// Execute an empty `CommitTransition` self-update on a channel for tree healing (24h jittered
    /// join self-update or >128-ct blank-subtree healing lottery) or relaxed active-sender PCS.
    pub(crate) async fn self_update_channel_impl(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
    ) -> Result<bool, MLSError> {
        let convo_uuid = uuid_v4(cid, "conversation_id")?;
        let db = self.require_db_mls()?;
        let Some(convo) = db.backend().get_conversation(cid)? else {
            return Ok(false);
        };
        let prior_coords = self.load_or_build_conversation_coords(cid)?;
        let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let prior_epoch = prior_coords["epoch"].as_u64().unwrap_or(0);
        let prior_gen = prior_coords["generation"].as_i64().unwrap_or(0);
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;

        let transition_uuid = uuid::Uuid::new_v4();
        let transition_id = transition_uuid.to_string();
        let now_secs = (now_ms().max(0) as u64) / 1_000;

        let (staged, kv_batch) = {
            let backend = db.backend();
            let overlay = KvWriteOverlay::new(backend.clone());
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
            let Some(mut group) =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
            else {
                return Ok(false);
            };
            if !group.is_active() || group.epoch().as_u64() != prior_epoch {
                return Ok(false);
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
            let staged =
                stage_mls_commit_in_overlay(backend, &mut group, &provider, &stage_ctx, |g, p| {
                    let bundle = g
                        .commit_builder()
                        .force_self_update(true)
                        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(now_secs))
                        .load_psks(p.storage())
                        .map_err(|e| {
                            MLSError::Cryptography(format!("self_update load_psks: {e:?}"))
                        })?
                        .use_ratchet_tree_extension(false)
                        .build(p.rand(), p.crypto(), signer, |_| true)
                        .map_err(|e| MLSError::Cryptography(format!("self_update build: {e:?}")))?
                        .stage_commit(p)
                        .map_err(|e| MLSError::Cryptography(format!("self_update stage: {e:?}")))?;
                    Ok((bundle.into_commit(), None))
                })?;
            drop(provider);
            (staged, overlay.into_batch())
        };

        let manifest = json!({
            "participantChanges": [],
            "leafChanges": [],
        });
        let (body, pending) = build_commit_transition_envelope(CommitEnvelopeParams {
            conversation_id: cid,
            transition_id,
            group_id: &convo.group_id,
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
                body_type: "blue.catbird.chat.defs#commitTransitionBody",
                signature_domain: "CATBIRD-CHAT-COMMIT\0",
                manifest,
                leave_request_id: None,
                recovery_request_id: None,
                removed_participant_did: None,
            },
        })?;
        match self
            .submit_own_commit(
                session_token,
                canonical_dev_id,
                auth_gen,
                signer,
                &body,
                pending,
            )
            .await
        {
            Ok(_) => Ok(true),
            Err(err) if is_stale_coordinates_error(&err) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Run channel tree healing (24h jittered join self-update + >128-ct blank-subtree healing
    /// hash lottery) and relaxed active-sender PCS (`Spec §6.3 #4–#5`) when due.
    pub(crate) async fn maybe_run_channel_maintenance(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
    ) -> Result<bool, MLSError> {
        let db = self.require_db_mls()?;
        let backend = db.backend();
        let Some(convo) = backend.get_conversation(cid)? else {
            return Ok(false);
        };
        if self.is_conversation_closed(cid)? {
            return Ok(false);
        }
        if backend
            .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
            .as_deref()
            != Some("channel")
        {
            return Ok(false);
        }
        let roster = self.cached_epoch_roster(&convo.group_id, convo.epoch)?;
        if !roster
            .leaves
            .iter()
            .any(|(d, dev)| d == &self.account_did && dev == canonical_dev_id)
        {
            return Ok(false);
        }

        let ts = now_ms();
        let mut record_heal_ms: Option<i64> = None;
        let mut init_marker: Option<(String, i64)> = None;
        let mut should_self_update = false;

        let join_due_key = channel_scaling::channel_join_self_update_due_key(cid, convo.generation);
        if let Some(due_ms) = backend
            .get_account_meta(&join_due_key)?
            .and_then(|raw| raw.parse::<i64>().ok())
        {
            if ts >= due_ms {
                should_self_update = true;
            }
        }

        if !should_self_update {
            let last_ct = backend
                .get_account_meta(&channel_scaling::channel_last_commit_ct_key(cid))?
                .and_then(|raw| raw.parse::<usize>().ok())
                .unwrap_or(0);
            if last_ct > channel_scaling::TREE_HEALING_CIPHERTEXT_THRESHOLD {
                let provider = db.openmls_provider()?;
                if let Some(group) =
                    MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                        .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                {
                    let tree = group.export_ratchet_tree();
                    let occupied = channel_scaling::extract_ratchet_tree_occupancy(&tree);
                    let own_idx = group.own_leaf_index().u32();
                    if channel_scaling::occupancy_leaf_has_blank_ancestor(&occupied, own_idx) {
                        let eligible_pool = group
                            .members()
                            .filter(|m| {
                                channel_scaling::occupancy_leaf_has_blank_ancestor(
                                    &occupied,
                                    m.index.u32(),
                                )
                            })
                            .count()
                            .max(1);
                        let last_heal_ms = backend
                            .get_account_meta(&channel_scaling::channel_tree_heal_last_ms_key(cid))?
                            .and_then(|raw| raw.parse::<i64>().ok());
                        if channel_scaling::evaluate_tree_healing_lottery(
                            cid,
                            convo.epoch.max(0) as u64,
                            canonical_dev_id,
                            last_ct,
                            true,
                            eligible_pool,
                            ts,
                            last_heal_ms,
                            channel_scaling::TREE_HEALING_DEFAULT_RATE_LIMIT_MS,
                        ) {
                            record_heal_ms = Some(ts);
                            should_self_update = true;
                        }
                    }
                }
            }
        }

        if !should_self_update {
            let path_key = channel_scaling::channel_last_path_update_ms_key(cid);
            let last_path_opt = backend
                .get_account_meta(&path_key)?
                .and_then(|raw| raw.parse::<i64>().ok());
            let last_path_ms = last_path_opt.unwrap_or(ts);
            let own_sent = backend
                .get_account_meta(&channel_scaling::channel_own_sent_since_update_key(cid))?
                .and_then(|raw| raw.parse::<u64>().ok())
                .unwrap_or(0);
            if last_path_opt.is_none() {
                init_marker = Some((path_key, ts));
            }
            should_self_update = channel_scaling::should_run_channel_pcs_self_update(
                own_sent,
                last_path_ms,
                ts,
                channel_scaling::CHANNEL_PCS_MAX_SENT_MESSAGES,
                channel_scaling::CHANNEL_PCS_MAX_ACTIVE_AGE_MS,
            );
        }

        if let Some((marker, marker_ts)) = init_marker {
            db.write_tx(|tx| tx.put_account_meta(&marker, &marker_ts.to_string(), marker_ts))?;
        }
        if !should_self_update {
            return Ok(false);
        }

        let updated = self
            .self_update_channel_impl(session_token, canonical_dev_id, signer, auth_gen, cid)
            .await?;
        if updated {
            let done_ms = now_ms();
            db.write_tx(|tx| {
                tx.put_account_meta(
                    &channel_scaling::channel_own_sent_since_update_key(cid),
                    "0",
                    done_ms,
                )?;
                tx.put_account_meta(
                    &channel_scaling::channel_last_path_update_ms_key(cid),
                    &done_ms.to_string(),
                    done_ms,
                )?;
                tx.delete_account_meta(&join_due_key)?;
                if let Some(heal_ms) = record_heal_ms {
                    tx.put_account_meta(
                        &channel_scaling::channel_tree_heal_last_ms_key(cid),
                        &heal_ms.to_string(),
                        heal_ms,
                    )?;
                    tx.put_account_meta(
                        &channel_scaling::channel_last_commit_ct_key(cid),
                        "0",
                        heal_ms,
                    )?;
                }
                Ok(())
            })?;
        }
        Ok(updated)
    }

    /// Channel batched membership fulfillment committer (`Spec §6.3 #1–#3`):
    /// - Bundles `1..=64` open recovery requests (`joinAdd`, generation-scoped `add`/`replace`)
    ///   and voluntary `requestLeave`s into one Commit per batch under
    ///   `signedBatchMembershipFulfillment`, strictly separating `JoinAddOnly` batches from
    ///   `SiblingAndMaintenance` batches (`D-2`/`O13`).
    /// - Deterministic-jitter committer spreading (`0..=3,000 ms` >10 leaves, zero desktop priority)
    ///   armed ONLY after confirming real pending batch work exists.
    /// - Enforces mandatory §5.5 OD-1A workspace admission on every channel `joinAdd` and `add`.
    /// - Omits inline `RatchetTree` extension `2`, emits compact `0xFF01` `rosterHash`, and signs
    ///   `sharedEncryptedGroupInfoSha256` + per-delivery `encryptedGroupSecretsSha256`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn fulfill_channel_membership_batches_with_state(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        signer: &SignatureKeyPair,
        auth_gen: i64,
        cid: &str,
        preloaded_state: Option<Value>,
    ) -> Result<(u32, Option<Value>), MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let db = self.require_db_mls()?;
        let closed = self.is_conversation_closed(cid)?;
        let local = self.local_coordinates(cid)?;
        let (Some(prior_coords), Some(convo)) = (
            local.filter(|_| !closed),
            db.backend().get_conversation(cid)?,
        ) else {
            return Ok((0, preloaded_state));
        };
        let prior_generation = prior_coords["generation"].as_i64().unwrap_or(-1);
        let prior_epoch = prior_coords["epoch"].as_u64().unwrap_or(0);
        let epoch_roster = self.cached_epoch_roster(&convo.group_id, convo.epoch)?;
        let leaves = epoch_roster.leaves;
        let leaves_with_keys = epoch_roster.leaves_with_keys;
        if !leaves
            .iter()
            .any(|(d, dev)| d == &self.account_did && dev == canonical_dev_id)
        {
            return Ok((0, preloaded_state));
        }

        let roster = stored_roster(db.backend(), cid)?;
        let invite_links = stored_invite_links(db.backend(), cid)?;

        let resp = match preloaded_state {
            Some(snapshot) => snapshot,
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
                Ok(val) => val,
                Err(err) if is_removal_refusal(&err) => return Ok((0, None)),
                Err(err) => return Err(err),
            },
        };

        let state_obj = resp.get("state").unwrap_or(&resp);
        let state_coords =
            chat_wire::canonicalize_wire_coordinate(&state_obj["coordinates"], Some(cid))?;
        if state_coords != prior_coords {
            return Ok((0, Some(resp)));
        }

        struct VerifiedBatchRecovery {
            candidate: PendingRecoveryCandidate,
            authorization: Value,
            requester_key: Vec<u8>,
            kp_bytes: Vec<u8>,
            kp_ref: Vec<u8>,
        }

        let mut verified_recoveries: BTreeMap<String, VerifiedBatchRecovery> = BTreeMap::new();
        let mut recovery_candidates: Vec<PendingRecoveryCandidate> = Vec::new();
        let mut cached_own_devices: Option<Value> = None;
        let mut peer_key_cache: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();

        for request in resp["pendingLeafRecoveryRequests"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if request["requesterDeviceStatus"].as_str() == Some("pending_approval")
                || request["deviceStatus"].as_str() == Some("pending_approval")
                || request["status"].as_str() == Some("pending_approval")
            {
                continue;
            }
            let (Some(req_id), Some(did), Some(device), Some(kind_str)) = (
                request["recoveryRequestId"].as_str(),
                request["requesterDid"].as_str(),
                request["requesterDeviceId"].as_str(),
                request["recoveryKind"].as_str(),
            ) else {
                continue;
            };
            let Some(batch_kind) = BatchRecoveryKind::parse(kind_str) else {
                continue;
            };
            if did == self.account_did && device == canonical_dev_id {
                continue;
            }
            let keys = match peer_key_cache.get(did) {
                Some(existing) => existing.clone(),
                None => match self
                    .verify_peer_device_keys_via_pds(session_token, did)
                    .await
                {
                    Ok(pairs) => {
                        peer_key_cache.insert(did.to_owned(), pairs.clone());
                        pairs
                    }
                    Err(_) => continue,
                },
            };
            let Some((_, requester_key)) = keys.iter().find(|(dev, _)| dev == device).cloned()
            else {
                continue;
            };
            if did == self.account_did {
                if cached_own_devices.is_none() {
                    cached_own_devices = Some(
                        self.ds_signed_get(
                            session_token,
                            canonical_dev_id,
                            "blue.catbird.chat.getOwnDevices",
                            &[("actorDeviceId", canonical_dev_id), ("limit", "100")],
                            signer,
                        )
                        .await?,
                    );
                }
                let own_ok = cached_own_devices
                    .as_ref()
                    .and_then(|r| r.get("items"))
                    .and_then(Value::as_array)
                    .and_then(|items| {
                        items
                            .iter()
                            .map(|item| item.get("device").unwrap_or(item))
                            .find(|d| d["deviceId"].as_str() == Some(device))
                    })
                    .is_some_and(|d| {
                        d["status"].as_str() == Some("active")
                            && d["verificationTier"].as_str() == Some("verified")
                            && chat_wire::json_bytes(&d["signaturePublicKey"])
                                .is_ok_and(|k| k == requester_key)
                    });
                if !own_ok {
                    continue;
                }
            }
            let authorization = match batch_kind {
                BatchRecoveryKind::JoinAdd => {
                    let Some(join_auth) = invite_links.pending_join_adds.get(req_id) else {
                        continue;
                    };
                    if join_auth.bound_generation != prior_generation
                        || join_auth.requester_did != did
                        || join_auth.requester_device_id != device
                    {
                        continue;
                    }
                    if leaves.iter().any(|(d, dev)| d == did && dev == device) {
                        continue;
                    }
                    if let Some(ref verified_roster) = roster {
                        if !chat_wire::roster_active(Some(verified_roster), did) {
                            continue;
                        }
                    }
                    // Mandatory §5.5 OD-1A Check (a) workspace membership & Space policy guard.
                    if !self.workspace_admits_add(cid, did).await.unwrap_or(false) {
                        continue;
                    }
                    chat_wire::join_add_authorization(join_auth)
                }
                BatchRecoveryKind::Add | BatchRecoveryKind::Replace => {
                    if request["signedRequest"].is_null() {
                        continue;
                    }
                    let Ok(body) = chat_wire::verify_signed_mutation_body(
                        &request["signedRequest"],
                        SignedMutationKind::LeafRecoveryRequest,
                        &requester_key,
                    ) else {
                        continue;
                    };
                    let Ok(authorization) =
                        chat_wire::leaf_recovery_request_authorization(&body, cid)
                    else {
                        continue;
                    };
                    // Channel `add`/`replace` are generation-scoped (`Spec §6.3 #2`).
                    if authorization["boundCoordinate"]["generation"].as_i64()
                        != Some(prior_generation)
                    {
                        continue;
                    }
                    let holds_leaf = leaves.iter().any(|(d, dev)| d == did && dev == device);
                    if batch_kind == BatchRecoveryKind::Replace && !holds_leaf {
                        continue;
                    }
                    if batch_kind == BatchRecoveryKind::Add && holds_leaf {
                        continue;
                    }
                    let verified_admission = db.backend().get_account_meta(
                        &chat_wire::verified_participant_admission_key(cid, did),
                    )?;
                    let verified_proof = if batch_kind == BatchRecoveryKind::Add {
                        self.verify_leaf_recovery_admission_proof_wasm(
                            &SyncSessionContext {
                                session_token,
                                canonical_dev_id,
                                signer,
                                auth_gen,
                            },
                            &AdmissionProofCheck {
                                authorization: &authorization,
                                requester_did: did,
                                requester_device_id: device,
                                requester_key: &requester_key,
                                group_leaves_with_keys: &leaves_with_keys,
                            },
                        )
                        .await
                        .ok()
                        .flatten()
                    } else {
                        None
                    };
                    let own_sibling_ok =
                        if did == self.account_did && batch_kind == BatchRecoveryKind::Add {
                            let expected_hex = hex::encode(&requester_key);
                            let locally_recognized = db
                                .backend()
                                .get_account_meta(&format!("recognized_own_device:{device}"))?
                                .is_some_and(|s| s.eq_ignore_ascii_case(&expected_hex));
                            locally_recognized || verified_proof == Some(true)
                        } else {
                            true
                        };
                    if !own_sibling_ok
                        || !chat_wire::recovery_request_entitled(
                            &authorization,
                            &leaves,
                            roster.as_ref(),
                            verified_admission.is_some(),
                            verified_proof.is_some(),
                            &self.account_did,
                            canonical_dev_id,
                        )
                    {
                        continue;
                    }
                    if batch_kind == BatchRecoveryKind::Add
                        && !self.workspace_admits_add(cid, did).await.unwrap_or(false)
                    {
                        continue;
                    }
                    authorization
                }
            };

            let Ok((kp_bytes, kp_ref)) = chat_wire::authorized_recovery_reservation_for_kind(
                &authorization,
                request,
                &state_obj["coordinates"],
                &prior_coords,
                cid,
                true,
            ) else {
                continue;
            };
            let candidate = PendingRecoveryCandidate {
                recovery_request_id: req_id.to_owned(),
                requester_did: did.to_owned(),
                requester_device_id: device.to_owned(),
                recovery_kind: batch_kind,
                requested_at: request["requestedAt"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            };
            recovery_candidates.push(candidate.clone());
            verified_recoveries.insert(
                req_id.to_owned(),
                VerifiedBatchRecovery {
                    candidate,
                    authorization,
                    requester_key,
                    kp_bytes,
                    kp_ref,
                },
            );
        }

        // Collect eligible generation-scoped voluntary `requestLeave` candidates on `channel`.
        let ts = now_ms();
        let mut leave_candidates: Vec<PendingLeaveCandidate> = Vec::new();
        for req in resp["pendingLeaveRequests"]
            .as_array()
            .into_iter()
            .flatten()
        {
            if req["status"].as_str() != Some("pending") {
                continue;
            }
            let (Some(leave_id), Some(requester_did)) =
                (req["leaveRequestId"].as_str(), req["requesterDid"].as_str())
            else {
                continue;
            };
            if requester_did == self.account_did {
                continue;
            }
            if let Some(exp) = req["expiresAt"].as_str() {
                if chrono::DateTime::parse_from_rfc3339(exp)
                    .is_ok_and(|dt| dt.timestamp_millis() <= ts)
                {
                    continue;
                }
            }
            let Ok(req_prior) = chat_wire::canonicalize_wire_coordinate(&req["prior"], Some(cid))
            else {
                continue;
            };
            if req_prior["generation"].as_i64() != Some(prior_generation) {
                continue;
            }
            if let Some(ref verified_roster) = roster {
                if !chat_wire::roster_active(Some(verified_roster), requester_did) {
                    continue;
                }
                if verified_roster[requester_did]["role"] == "admin"
                    && !verified_roster
                        .as_object()
                        .into_iter()
                        .flatten()
                        .any(|(other, row)| {
                            other != requester_did
                                && row["status"] == "active"
                                && row["role"] == "admin"
                        })
                {
                    continue;
                }
            }
            if !leaves.iter().any(|(d, _)| d == requester_did) {
                continue;
            }
            // The server's list only points at requests; the signed one must be recorded here.
            let consent = db
                .backend()
                .get_account_meta(&crate::security_policy::verified_leave_request_key(
                    cid, leave_id,
                ))?
                .and_then(|raw| {
                    serde_json::from_str::<crate::security_policy::VerifiedLeaveRequestRecord>(&raw)
                        .ok()
                });
            if !consent.is_some_and(|consent| {
                consent.is_open_request(cid, leave_id, requester_did, ts)
                    && consent.prior["generation"].as_i64() == Some(prior_generation)
            }) {
                continue;
            }
            leave_candidates.push(PendingLeaveCandidate {
                leave_request_id: leave_id.to_owned(),
                requester_did: requester_did.to_owned(),
                requested_at: req["requestedAt"].as_str().unwrap_or_default().to_owned(),
            });
        }

        let batches = channel_scaling::plan_membership_fulfillment_batches(
            recovery_candidates,
            leave_candidates,
            Vec::new(),
            channel_scaling::MAX_BATCH_MEMBERSHIP_ITEMS,
        );
        let ready_key = channel_scaling::channel_committer_spread_ready_key(cid, prior_epoch);
        if batches.is_empty() {
            if db.backend().get_account_meta(&ready_key)?.is_some() {
                db.write_tx(|tx| tx.delete_account_meta(&ready_key))?;
            }
            return Ok((0, Some(resp)));
        }

        // Deterministic-jitter committer spreading (`Spec §6.3 #3`, zero desktop priority):
        // arm/enforce ONLY after confirming real pending batch work exists (`!batches.is_empty()`).
        let jitter_ms = channel_scaling::compute_committer_jitter_delay_ms(
            cid,
            prior_epoch,
            canonical_dev_id,
            leaves.len(),
        );
        if jitter_ms > 0 {
            let spread_now = now_ms();
            let ready_at = db
                .backend()
                .get_account_meta(&ready_key)?
                .and_then(|raw| raw.parse::<i64>().ok());
            match ready_at {
                None => {
                    let target = spread_now.saturating_add(jitter_ms as i64);
                    db.write_tx(|tx| {
                        tx.put_account_meta(&ready_key, &target.to_string(), spread_now)
                    })?;
                    return Ok((0, Some(resp)));
                }
                Some(target) if spread_now < target => {
                    return Ok((0, Some(resp)));
                }
                Some(_) => {}
            }
        }

        let batch: &PlannedMembershipBatch = &batches[0];
        let batch_kinds: Vec<BatchRecoveryKind> =
            batch.recoveries.iter().map(|r| r.recovery_kind).collect();
        channel_scaling::validate_batch_composition(&batch_kinds)?;

        let convo_uuid = uuid_v4(cid, "conversation_id")?;
        let transition_uuid = uuid::Uuid::new_v4();
        let transition_id = transition_uuid.to_string();
        let welcome_id = uuid::Uuid::new_v4().to_string();
        let now_secs = (now_ms().max(0) as u64) / 1_000;
        let prior_sv = prior_coords["stateVersion"].as_i64().unwrap_or(0);
        let prior_gen = prior_coords["generation"].as_i64().unwrap_or(0);
        let prior_group_id = chat_wire::json_bytes(&prior_coords["groupId"])?;
        let prior_gch = chat_wire::json_bytes(&prior_coords["groupContextHash"])?;
        let prior_ctag = chat_wire::json_bytes(&prior_coords["confirmationTag"])?;

        let built = {
            let backend = db.backend();
            let overlay = KvWriteOverlay::new(backend.clone());
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
            let Some(mut group) =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
            else {
                return Ok((0, Some(resp)));
            };
            if !group.is_active()
                || convo.generation != prior_gen
                || convo.group_id != prior_group_id
                || group.epoch().as_u64() != prior_epoch
            {
                return Ok((0, Some(resp)));
            }
            let (local_gch, local_ctag) =
                chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
            if local_gch.as_slice() != prior_gch.as_slice()
                || local_ctag.as_slice() != prior_ctag.as_slice()
            {
                return Ok((0, Some(resp)));
            }

            let mut remove_indices: Vec<LeafNodeIndex> = Vec::new();
            let mut add_kps: Vec<KeyPackage> = Vec::new();
            let mut leaf_change_rows: Vec<(String, String, u8, Value)> = Vec::new();
            let mut participant_changes: Vec<Value> = Vec::new();
            let mut fulfilled_recovery_ids: Vec<String> = Vec::new();
            let mut fulfilled_leave_ids: Vec<String> = Vec::new();
            let mut delivery_meta: Vec<(String, String, String, Vec<u8>)> = Vec::new();

            for rec in &batch.recoveries {
                let Some(vr) = verified_recoveries.get(&rec.recovery_request_id) else {
                    continue;
                };
                // One unusable KeyPackage must not hold up everyone else in the batch.
                let usable_kp = (|| {
                    let MlsMessageBodyIn::KeyPackage(kp_in) =
                        MlsMessageIn::tls_deserialize_exact(&vr.kp_bytes)
                            .map_err(|e| {
                                MLSError::Cryptography(format!("deserialize batch KP: {e:?}"))
                            })?
                            .extract()
                    else {
                        return Err(MLSError::Cryptography("batch KP is no KeyPackage".into()));
                    };
                    let validated = catbird_mls::sim_hooks::validate_key_package_at(
                        kp_in,
                        provider.crypto(),
                        ProtocolVersion::Mls10,
                        now_secs,
                    )
                    .map_err(|e| MLSError::Cryptography(format!("validate batch KP: {e:?}")))?;
                    chat_wire::require_recovery_key_package(
                        &vr.authorization,
                        &validated,
                        &vr.kp_ref,
                        &vr.requester_key,
                        &provider,
                    )?;
                    Ok(validated)
                })();
                let validated_kp = match usable_kp {
                    Ok(validated) => validated,
                    Err(err) => {
                        tracing::warn!(
                            conversation_id = cid,
                            recovery_request_id = %rec.recovery_request_id,
                            %err,
                            "skipping batch recovery with an unusable KeyPackage"
                        );
                        continue;
                    }
                };
                let target_identity = format!(
                    "{}#{}",
                    vr.candidate.requester_did, vr.candidate.requester_device_id
                );
                let held: Vec<LeafNodeIndex> = group
                    .members()
                    .filter(|m| m.credential.serialized_content() == target_identity.as_bytes())
                    .map(|m| m.index)
                    .collect();
                match vr.candidate.recovery_kind {
                    BatchRecoveryKind::Replace => {
                        if held.len() != 1 {
                            continue;
                        }
                        remove_indices.push(held[0]);
                        leaf_change_rows.push((
                            vr.candidate.requester_did.clone(),
                            vr.candidate.requester_device_id.clone(),
                            0,
                            json!({
                                "$type": "blue.catbird.chat.defs#removeLeaf",
                                "userDid": vr.candidate.requester_did,
                                "deviceId": vr.candidate.requester_device_id,
                            }),
                        ));
                    }
                    BatchRecoveryKind::JoinAdd | BatchRecoveryKind::Add => {
                        if !held.is_empty() {
                            continue;
                        }
                    }
                }
                add_kps.push(validated_kp);
                fulfilled_recovery_ids.push(vr.candidate.recovery_request_id.clone());
                leaf_change_rows.push((
                    vr.candidate.requester_did.clone(),
                    vr.candidate.requester_device_id.clone(),
                    1,
                    json!({
                        "$type": "blue.catbird.chat.defs#addLeafByRecovery",
                        "userDid": vr.candidate.requester_did,
                        "deviceId": vr.candidate.requester_device_id,
                        "recoveryRequestId": vr.candidate.recovery_request_id,
                        "keyPackageRef": { "$bytes": STANDARD.encode(&vr.kp_ref) },
                    }),
                ));
                delivery_meta.push((
                    vr.candidate.requester_did.clone(),
                    vr.candidate.requester_device_id.clone(),
                    vr.candidate.recovery_request_id.clone(),
                    vr.kp_ref.clone(),
                ));
            }

            for leave in &batch.leaves {
                let prefix = format!("{}#", leave.requester_did);
                let mut matched_any = false;
                for m in group.members() {
                    if let Ok(id_str) = std::str::from_utf8(m.credential.serialized_content()) {
                        if let Some(dev_part) = id_str.strip_prefix(&prefix) {
                            matched_any = true;
                            remove_indices.push(m.index);
                            leaf_change_rows.push((
                                leave.requester_did.clone(),
                                dev_part.to_owned(),
                                0,
                                json!({
                                    "$type": "blue.catbird.chat.defs#removeLeaf",
                                    "userDid": leave.requester_did,
                                    "deviceId": dev_part,
                                }),
                            ));
                        }
                    }
                }
                if matched_any {
                    fulfilled_leave_ids.push(leave.leave_request_id.clone());
                    participant_changes.push(json!({
                        "$type": "blue.catbird.chat.defs#removeParticipant",
                        "userDid": leave.requester_did,
                    }));
                }
            }

            if leaf_change_rows.is_empty() {
                None
            } else {
                participant_changes.sort_by(|a, b| {
                    a["userDid"]
                        .as_str()
                        .unwrap_or("")
                        .as_bytes()
                        .cmp(b["userDid"].as_str().unwrap_or("").as_bytes())
                });
                participant_changes.dedup_by(|a, b| a["userDid"].as_str() == b["userDid"].as_str());
                leaf_change_rows.sort_by(|a, b| {
                    a.0.as_bytes()
                        .cmp(b.0.as_bytes())
                        .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
                        .then_with(|| a.2.cmp(&b.2))
                });
                leaf_change_rows.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1 && a.2 == b.2);
                let leaf_changes: Vec<Value> = leaf_change_rows.into_iter().map(|r| r.3).collect();

                let mut post_roster = roster.clone();
                if let Some(ref mut r) = post_roster {
                    if let Some(obj) = r.as_object_mut() {
                        for p in &participant_changes {
                            if let Some(d) = p["userDid"].as_str() {
                                obj.remove(d);
                            }
                        }
                    }
                }
                let has_adds = !add_kps.is_empty();
                if has_adds && !fulfilled_leave_ids.is_empty() {
                    // A leave opens a new era, which only the merged Commit can derive, so a
                    // joiner in the same Commit could not be told which era it joined.
                    return Err(MLSError::InvalidState(format!(
                        "channel {cid} batch mixes joins with leaves"
                    )));
                }
                let welcome_exts = if has_adds {
                    channel_welcome_extensions(
                        backend,
                        &ChannelWelcomeContext {
                            cid,
                            generation: prior_gen,
                            next_epoch: prior_epoch.saturating_add(1),
                            roster: post_roster.as_ref(),
                            has_join_add: batch
                                .recoveries
                                .iter()
                                .any(|r| r.recovery_kind == BatchRecoveryKind::JoinAdd),
                            has_sibling_add_or_replace: batch.recoveries.iter().any(|r| {
                                matches!(
                                    r.recovery_kind,
                                    BatchRecoveryKind::Add | BatchRecoveryKind::Replace
                                )
                            }),
                        },
                    )?
                } else {
                    Vec::new()
                };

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
                    backend,
                    &mut group,
                    &provider,
                    &stage_ctx,
                    |g, p| {
                        let mut builder = g
                            .commit_builder()
                            .propose_removals(remove_indices)
                            .propose_adds(add_kps)
                            .force_self_update(true)
                            .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(now_secs))
                            .load_psks(p.storage())
                            .map_err(|e| MLSError::Cryptography(format!("batch commit: {e:?}")))?
                            .use_ratchet_tree_extension(false);
                        if has_adds {
                            builder = builder
                                .create_group_info_with_extensions(welcome_exts)
                                .map_err(|e| {
                                    MLSError::Cryptography(format!("batch attestation: {e:?}"))
                                })?;
                        }
                        let bundle = builder
                            .build(p.rand(), p.crypto(), signer, |_| true)
                            .map_err(|e| {
                                MLSError::Cryptography(format!("batch build commit: {e:?}"))
                            })?
                            .stage_commit(p)
                            .map_err(|e| {
                                MLSError::Cryptography(format!("batch stage commit: {e:?}"))
                            })?;
                        let welcome = if has_adds {
                            Some(bundle.to_welcome_msg().ok_or_else(|| {
                                MLSError::Cryptography(
                                    "batch Commit with Adds produced no Welcome".into(),
                                )
                            })?)
                        } else {
                            None
                        };
                        Ok((bundle.into_commit(), welcome))
                    },
                )?;
                drop(provider);
                let kv_batch = overlay.into_batch();
                Some((
                    staged,
                    kv_batch,
                    leaf_changes,
                    participant_changes,
                    fulfilled_recovery_ids,
                    fulfilled_leave_ids,
                    delivery_meta,
                ))
            }
        };

        let Some((
            staged,
            kv_batch,
            leaf_changes,
            participant_changes,
            fulfilled_recovery_ids,
            fulfilled_leave_ids,
            delivery_meta,
        )) = built
        else {
            return Ok((0, Some(resp)));
        };

        let mut manifest_obj = serde_json::Map::new();
        manifest_obj.insert(
            "participantChanges".to_owned(),
            Value::Array(participant_changes),
        );
        manifest_obj.insert("leafChanges".to_owned(), Value::Array(leaf_changes));
        if !fulfilled_recovery_ids.is_empty() {
            manifest_obj.insert(
                "recoveryRequestIds".to_owned(),
                Value::Array(
                    fulfilled_recovery_ids
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        if !fulfilled_leave_ids.is_empty() {
            manifest_obj.insert(
                "leaveRequestIds".to_owned(),
                Value::Array(
                    fulfilled_leave_ids
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        if let Some(ref welcome_bytes) = staged.welcome_bytes {
            let parsed = channel_scaling::parse_welcome_wire_components(welcome_bytes)?;
            let egs_hash_by_ref: BTreeMap<&[u8], [u8; 32]> = parsed
                .secrets
                .iter()
                .map(|s| (s.key_package_ref.as_slice(), s.sha256))
                .collect();
            let mut deliveries = Vec::with_capacity(delivery_meta.len());
            for (r_did, r_dev, req_id, kp_ref) in &delivery_meta {
                let egs_sha = egs_hash_by_ref.get(kp_ref.as_slice()).ok_or_else(|| {
                    MLSError::Cryptography(
                        "batch Welcome missing EncryptedGroupSecrets for delivery".into(),
                    )
                })?;
                deliveries.push(json!({
                    "recipientDid": r_did,
                    "recipientDeviceId": r_dev,
                    "recoveryRequestId": req_id,
                    "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
                    "encryptedGroupSecretsSha256": STANDARD.encode(egs_sha),
                }));
            }
            manifest_obj.insert(
                "welcomeBundle".to_owned(),
                json!({
                    "welcomeId": welcome_id,
                    "framing": "mlsMessage",
                    "contentType": "welcome",
                    "opaqueWelcome": { "$bytes": STANDARD.encode(welcome_bytes) },
                    "sharedEncryptedGroupInfoSha256": STANDARD.encode(parsed.shared_encrypted_group_info_sha256),
                    "deliveries": deliveries,
                }),
            );
        }

        let total_items = (fulfilled_recovery_ids.len() + fulfilled_leave_ids.len()).max(1) as u32;
        let (body, pending) = build_commit_transition_envelope(CommitEnvelopeParams {
            conversation_id: cid,
            transition_id,
            group_id: &convo.group_id,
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
                body_type: "blue.catbird.chat.defs#batchMembershipFulfillmentBody",
                signature_domain: "CATBIRD-CHAT-BATCH-MEMBERSHIP-FULFILL\0",
                manifest: Value::Object(manifest_obj),
                leave_request_id: None,
                recovery_request_id: None,
                removed_participant_did: None,
            },
        })?;
        match self
            .submit_own_commit(
                session_token,
                canonical_dev_id,
                auth_gen,
                signer,
                &body,
                pending,
            )
            .await
        {
            Ok(_) => {
                db.write_tx(|tx| tx.delete_account_meta(&ready_key))?;
                Ok((total_items, None))
            }
            Err(err) if is_stale_coordinates_error(&err) => Ok((0, None)),
            Err(err) => Err(err),
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// `#[wasm_bindgen]` Wave 2 Scaling Methods on `WasmMlsClient`
// ═══════════════════════════════════════════════════════════════════════════

#[wasm_bindgen]
impl WasmMlsClient {
    /// Fetch one snapshot-committed page from `blue.catbird.chat.getConversationRoster`
    /// (`Spec §6.4 #1`). Throws an error containing `"SnapshotChanged"` on HTTP 409.
    #[wasm_bindgen(js_name = getConversationRosterPage)]
    pub async fn get_conversation_roster_page(
        &self,
        conversation_id: String,
        cursor: Option<String>,
        limit: Option<u32>,
        roster_version: Option<f64>,
    ) -> Result<JsValue, JsValue> {
        self.require_personal_session_for_mls_ops()
            .map_err(mls_to_js_err)?;
        let cid = uuid_v4(&conversation_id, "conversation_id")
            .map_err(mls_to_js_err)?
            .hyphenated()
            .to_string();
        let (session_token, canonical_dev_id) =
            self.require_live_session().map_err(mls_to_js_err)?;
        let (signer, _) = self
            .load_enrolled_signer_and_auth_gen()
            .map_err(mls_to_js_err)?;
        let rv = roster_version.map(|v| v as i64);
        let page = self
            .get_conversation_roster_page_with_signer(
                &session_token,
                &cid,
                cursor.as_deref(),
                limit,
                rv,
                &canonical_dev_id,
                &signer,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&page)
    }

    /// Paginate `blue.catbird.chat.getConversationRoster` to completion with automatic
    /// `409 SnapshotChanged` restart and constant-time 32-byte `rosterHash` verification (`O8`).
    #[wasm_bindgen(js_name = fetchCompleteConversationRoster)]
    pub async fn fetch_complete_conversation_roster(
        &self,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        self.require_personal_session_for_mls_ops()
            .map_err(mls_to_js_err)?;
        let cid = uuid_v4(&conversation_id, "conversation_id")
            .map_err(mls_to_js_err)?
            .hyphenated()
            .to_string();
        let (session_token, canonical_dev_id) =
            self.require_live_session().map_err(mls_to_js_err)?;
        let (signer, _) = self
            .load_enrolled_signer_and_auth_gen()
            .map_err(mls_to_js_err)?;
        let full = self
            .fetch_complete_conversation_roster_with_signer(
                &session_token,
                &cid,
                &canonical_dev_id,
                &signer,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&full)
    }

    /// Return current `D-1` background device-key verification progress for a channel (`Spec §6.4 #4`).
    #[wasm_bindgen(js_name = getChannelVerificationProgress)]
    pub fn get_channel_verification_progress(
        &self,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        let progress = self
            .get_channel_verification_progress_impl(&conversation_id)
            .map_err(mls_to_js_err)?;
        to_js_val(&progress)
    }

    /// Advance the bounded 5-way background `D-1` verification backlog for a channel, prioritizing
    /// recently active senders first (`Spec §6.4 #4`).
    #[wasm_bindgen(js_name = advanceChannelD1VerificationBacklog)]
    pub async fn advance_channel_d1_verification_backlog(
        &self,
        conversation_id: String,
        max_dids: Option<u32>,
    ) -> Result<JsValue, JsValue> {
        let progress = self
            .advance_channel_d1_verification_backlog_impl(&conversation_id, max_dids)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&progress)
    }

    /// Return all `O12` quarantined inbound channel message records ordered by sequence number.
    #[wasm_bindgen(js_name = listChannelD1QuarantinedEntries)]
    pub fn list_channel_d1_quarantined_entries(
        &self,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        let records = self
            .list_channel_d1_quarantined_entries_impl(&conversation_id)
            .map_err(mls_to_js_err)?;
        to_js_val(&records)
    }

    /// Return effective per-channel notification mode (`"all" | "mentions" | "muted"`),
    /// defaulting to `"mentions"` when the channel has `> 50` members (`Spec §6.5`).
    #[wasm_bindgen(js_name = getChannelNotificationMode)]
    pub fn get_channel_notification_mode(
        &self,
        conversation_id: String,
    ) -> Result<String, JsValue> {
        let mode = self
            .get_channel_notification_mode_impl(&conversation_id)
            .map_err(mls_to_js_err)?;
        Ok(mode.as_wire_str().to_owned())
    }

    /// Set this device's push notification mode (`"all" | "mentions" | "muted"`) for a channel
    /// via `POST /xrpc/blue.catbird.chat.setConversationPushLevel` and persist locally.
    #[wasm_bindgen(js_name = setChannelNotificationMode)]
    pub async fn set_channel_notification_mode(
        &self,
        conversation_id: String,
        mode: String,
    ) -> Result<String, JsValue> {
        let parsed = ChannelNotificationMode::from_wire_str(&mode).map_err(mls_to_js_err)?;
        let saved = self
            .set_channel_notification_mode_impl(&conversation_id, parsed)
            .await
            .map_err(mls_to_js_err)?;
        Ok(saved.as_wire_str().to_owned())
    }

    /// Fetch this device's push notification mode from
    /// `GET /xrpc/blue.catbird.chat.getConversationPushLevel` and cache locally.
    #[wasm_bindgen(js_name = fetchChannelNotificationMode)]
    pub async fn fetch_channel_notification_mode(
        &self,
        conversation_id: String,
    ) -> Result<String, JsValue> {
        let mode = self
            .fetch_channel_notification_mode_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)?;
        Ok(mode.as_wire_str().to_owned())
    }

    /// List all server-marked 60-day dormant leaves (`deviceStatus == "dormant"`) in a channel.
    #[wasm_bindgen(js_name = listDormantChannelLeaves)]
    pub async fn list_dormant_channel_leaves(
        &self,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        let leaves = self
            .list_dormant_channel_leaves_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&leaves)
    }

    /// Remove up to `max_removals` (1..=64) 60-day dormant leaves in one batched Commit.
    #[wasm_bindgen(js_name = cleanupDormantChannelLeaves)]
    pub async fn cleanup_dormant_channel_leaves(
        &self,
        conversation_id: String,
        max_removals: u32,
    ) -> Result<u32, JsValue> {
        self.cleanup_dormant_channel_leaves_impl(&conversation_id, max_removals)
            .await
            .map_err(mls_to_js_err)
    }

    /// Auto-rotate any active channel invite link whose denial list has reached `>= 100` entries.
    #[wasm_bindgen(js_name = autoRotateChannelInviteLinksIfNeeded)]
    pub async fn auto_rotate_channel_invite_links_if_needed(
        &self,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        let rotated = self
            .auto_rotate_channel_invite_links_if_needed_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&rotated)
    }

    /// Return the deterministic-jitter committer fulfillment delay (ms) for this device in `cid`.
    #[wasm_bindgen(js_name = committerFulfillmentDelayMs)]
    pub fn committer_fulfillment_delay_ms(&self, conversation_id: String) -> Result<u64, JsValue> {
        self.committer_fulfillment_delay_ms_impl(&conversation_id)
            .map_err(mls_to_js_err)
    }

    /// Run due channel tree healing (24h join self-update / >128-ct blank-subtree lottery) or
    /// relaxed active-sender PCS self-update for `conversation_id`.
    #[wasm_bindgen(js_name = runChannelMaintenanceIfDue)]
    pub async fn run_channel_maintenance_if_due(
        &self,
        conversation_id: String,
    ) -> Result<bool, JsValue> {
        self.require_personal_session_for_mls_ops()
            .map_err(mls_to_js_err)?;
        let cid = uuid_v4(&conversation_id, "conversation_id")
            .map_err(mls_to_js_err)?
            .hyphenated()
            .to_string();
        let _guard = self.room_sync.acquire(&cid).await;
        let (session_token, canonical_dev_id) =
            self.require_live_session().map_err(mls_to_js_err)?;
        let (signer, auth_gen) = self
            .load_enrolled_signer_and_auth_gen()
            .map_err(mls_to_js_err)?;
        self.maybe_run_channel_maintenance(
            &session_token,
            &canonical_dev_id,
            &signer,
            auth_gen,
            &cid,
        )
        .await
        .map_err(mls_to_js_err)
    }
}

#[cfg(test)]
mod roster_reconstruction_tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    fn row(role: &str) -> Value {
        json!({ "role": role, "status": "active" })
    }

    fn hash(roster: &Value) -> Vec<u8> {
        channel_scaling::compute_canonical_roster_hash_from_roster_value(roster)
            .unwrap()
            .to_vec()
    }

    fn entry(participant_changes: Value, leaf_changes: Value) -> Value {
        json!({ "signedRequest": { "body": { "manifest": {
            "participantChanges": participant_changes,
            "leafChanges": leaf_changes,
        } } } })
    }

    #[wasm_bindgen_test]
    fn a_roster_is_rebuilt_from_later_changes_only_when_its_hash_matches() {
        let attested = json!({
            "did:plc:admin": row("admin"),
            "did:plc:gone": row("moderator"),
            "did:plc:me": row("member"),
            "did:plc:noleaf": row("member"),
        });
        // Since the Welcome: `gone` left, `late` and `later` joined, `admin` was made a member.
        let current = json!({
            "did:plc:admin": row("member"),
            "did:plc:late": row("member"),
            "did:plc:later": row("member"),
            "did:plc:me": row("member"),
            "did:plc:noleaf": row("member"),
        });
        let entries = [
            entry(
                json!([{ "$type": "blue.catbird.chat.defs#removeParticipant", "userDid": "did:plc:gone" }]),
                json!([]),
            ),
            entry(
                json!([
                    { "$type": "blue.catbird.chat.defs#addParticipant", "userDid": "did:plc:late" },
                    { "$type": "blue.catbird.chat.defs#changeParticipantRole", "userDid": "did:plc:admin" },
                ]),
                json!([{ "$type": "blue.catbird.chat.defs#addLeafByRecovery", "userDid": "did:plc:later" }]),
            ),
        ];
        let welcome: BTreeSet<String> = ["did:plc:admin", "did:plc:gone", "did:plc:me"]
            .map(str::to_owned)
            .into();
        let (earlier, unknown_roles) = roster_before_entries(&current, &entries, &welcome);
        assert_eq!(
            unknown_roles,
            ["did:plc:admin", "did:plc:gone"].map(str::to_owned).into()
        );
        assert!(!roster_matches_hash(
            &roster_with_exact_members(&current, &welcome),
            &hash(&attested)
        ));
        assert_eq!(
            roster_with_attested_roles(earlier.clone(), &unknown_roles, &hash(&attested)),
            Some(attested)
        );

        let another = json!({ "did:plc:stranger": row("admin") });
        assert_eq!(
            roster_with_attested_roles(earlier, &unknown_roles, &hash(&another)),
            None
        );
    }
}

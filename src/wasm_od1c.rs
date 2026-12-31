//! Browser WASM Wave 4 `OD-1C` Server-Side Delegation-Token Client Engine (`Task W4-2`).
//!
//! Brings browser WASM into full cryptographic and behavioral parity with native
//! `catbird_mls::workspaces::od1c` and `catbird_mls::client::live_plane` (`b530edae9ddb`):
//! - Per-request non-deduplicated `com.atproto.space.getDelegationToken` minting
//!   (`cache-control: no-store, no-cache, max-age=0`, `pragma: no-cache`, unique UUIDv4
//!   `x-catbird-no-dedup`) with strict local JWT claim validation (`validate_delegation_jwt_claims`)
//! - Strict legacy-PDS `SpacesUnsupportedByPds` detection ONLY on HTTP `404` or XRPC
//!   `MethodNotFound` / `XRPCNotSupported` (never on `400 InvalidRequest`)
//! - `429 Retry-After` backoff persisted in `channel_delegation_leases` (never spinning, never
//!   granting stale-allow)
//! - Proactive ~4.5-minute (270s) lease tracking + reactive single-retry on
//!   `ChannelAuthorizationRequired` + forced fresh single-use mint on `requestLeafRecovery`
//! - Policy B bounded stale-allow signal parsing (`X-Catbird-Workspace-Host-Stale-Allow: true` /
//!   `"workspaceHostStaleAllow": true`) surfacing non-blocking `ChannelAuthOutageState` banner
//!   and auto-clearing on healthy responses
//! - Admin-signed `setWorkspaceBinding` (`#setWorkspaceBindingBody`, immutable `groupDid` guard,
//!   fail-closed `PublicReadSpaceForbidden`)
//! - Global static `inviteSecret` stripping (`stripChannelInviteSecret`) & linkless OD-1C channel
//!   joins / `approvalRequired` knocks (`joinChannelWithDelegation`).

#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use openmls::prelude::tls_codec::Serialize as TlsSerialize;
use openmls::prelude::*;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use wasm_bindgen::prelude::*;

use catbird_mls::canonical_transport::{derive_key_id, CanonicalOperation};
use catbird_mls::chat_v2::transcript::SignedMutationKind;
use catbird_mls::chat_v2::wire::SET_WORKSPACE_BINDING_ENTRY_KIND;
use catbird_mls::client::did_url::bare_did;
use catbird_mls::client::traits::{PlatformHttpHeader, PlatformHttpResponse};
use catbird_mls::client::{chat_wire, RedeemInviteLinkOutcomeDto, RedeemInviteLinkResult};
use catbird_mls::metadata::{
    validate_workspace_binding, validate_workspace_binding_transition, ChannelHistoryPolicy,
    ChannelPostPolicy, WorkspaceBinding,
};
use catbird_mls::storage::driver_wasm::WasmSqlBackend;
use catbird_mls::storage::{OpenMlsKvProvider, OpenMlsKvStorage};
use catbird_mls::workspaces::{
    build_linkless_channel_redemption_body, build_set_workspace_binding_body,
    channel_od1c_enabled_meta_key, channel_space_group_did, channel_workspace_binding_meta_key,
    classify_od1c_wire_error, compute_channel_auth_outage_state, delegation_token_audience,
    evaluate_delegation_refresh_slot, inject_delegation_token_into_request_json,
    is_legacy_pds_spaces_unsupported, od1c_error_to_mls_error, parse_stale_allow_signal,
    strip_static_invite_secret_from_channel_record, validate_delegation_jwt_claims,
    ChannelAuthOutageState, ChannelDelegationErrorKind, ChannelDelegationLeaseRecord,
    ChannelRecord, ChannelRecordDto, JoinChannelOd1cInput, SetWorkspaceBindingResult,
    CHANNEL_COLLECTION, OD1C_GLOBAL_ENABLED_META_KEY, OD1C_NO_DEDUP_HEADER,
    OD1C_PROACTIVE_LEASE_TTL_MS, OD1C_REFRESH_SLOT_LEASE_MS, SPACES_UNSUPPORTED_BY_PDS_MESSAGE,
};
use catbird_mls::MLSError;

use crate::protocol::CIPHERSUITE;
use crate::wasm_client::{mls_to_js_err, now_ms, now_secs, WasmMlsClient};
use crate::wasm_client_sync::{
    check_ds_post_json_status, record_post_policy_in_timeline, stored_roster,
    verify_own_entry_answer, DsResponse,
};
use crate::wasm_util::{require_uuid_v4 as uuid_v4, to_js_val};

const GET_DELEGATION_TOKEN_NSID: &str = "com.atproto.space.getDelegationToken";
const INVITE_JOIN_KP_LIFETIME_SECS: u64 = 7 * 24 * 60 * 60;

fn encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            other => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

fn ds_response_to_platform(resp: &DsResponse) -> PlatformHttpResponse {
    PlatformHttpResponse {
        status: resp.status,
        headers: resp
            .headers
            .iter()
            .map(|(name, value)| PlatformHttpHeader {
                name: name.clone(),
                value: value.clone(),
            })
            .collect(),
        body: resp.body.clone(),
    }
}

fn response_error_detail(body: &[u8]) -> Option<String> {
    let val = serde_json::from_slice::<Value>(body).ok()?;
    val.get("message")
        .or_else(|| val.get("error"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StripInviteSecretResult {
    record_json: String,
    changed: bool,
}

// ═══════════════════════════════════════════════════════════════════════════
// Pure Top-Level `#[wasm_bindgen]` Wave 4 OD-1C Helpers
// ═══════════════════════════════════════════════════════════════════════════

/// Canonical delegation token audience `"{groupDid}#atproto_pds"`.
#[wasm_bindgen(js_name = delegationTokenAudience)]
pub fn delegation_token_audience_js(group_did: String) -> Result<String, JsValue> {
    delegation_token_audience(&group_did).map_err(mls_to_js_err)
}

/// Extract canonical `<groupDid>` authority from `at:space/<groupDid>/blue.catbird.chat.channels/<skey>`.
#[wasm_bindgen(js_name = channelSpaceGroupDid)]
pub fn channel_space_group_did_js(channel_space_uri: String) -> Result<String, JsValue> {
    channel_space_group_did(&channel_space_uri).map_err(mls_to_js_err)
}

/// Strictly detect a legacy PDS lacking ATProto Spaces delegation support (ONLY HTTP `404` or
/// XRPC `MethodNotFound` / `XRPCNotSupported`; NEVER `400 InvalidRequest`).
#[wasm_bindgen(js_name = isLegacyPdsSpacesUnsupported)]
pub fn is_legacy_pds_spaces_unsupported_js(status: u16, body: Vec<u8>) -> bool {
    is_legacy_pds_spaces_unsupported(status, &body)
}

/// Pure UI projection from a [`ChannelDelegationLeaseRecord`] to a non-blocking
/// [`ChannelAuthOutageState`] banner state.
#[wasm_bindgen(js_name = computeChannelAuthOutageState)]
pub fn compute_channel_auth_outage_state_js(
    lease_js: JsValue,
    now_ms_val: Option<f64>,
) -> Result<JsValue, JsValue> {
    let lease: Option<ChannelDelegationLeaseRecord> =
        if lease_js.is_null() || lease_js.is_undefined() {
            None
        } else {
            Some(serde_wasm_bindgen::from_value(lease_js).map_err(|e| {
                JsValue::from_str(&format!("invalid ChannelDelegationLeaseRecord: {e}"))
            })?)
        };
    let ts = now_ms_val.map(|v| v as i64).unwrap_or_else(now_ms);
    let state = compute_channel_auth_outage_state(lease.as_ref(), ts);
    to_js_val(&state)
}

/// Pure multi-process cold-cache refresh-slot evaluation helper.
#[wasm_bindgen(js_name = evaluateDelegationRefreshSlot)]
pub fn evaluate_delegation_refresh_slot_js(
    existing_js: JsValue,
    holder_id: String,
    now_ms_val: f64,
    slot_ttl_ms: Option<f64>,
) -> Result<JsValue, JsValue> {
    let existing: Option<ChannelDelegationLeaseRecord> =
        if existing_js.is_null() || existing_js.is_undefined() {
            None
        } else {
            Some(serde_wasm_bindgen::from_value(existing_js).map_err(|e| {
                JsValue::from_str(&format!("invalid ChannelDelegationLeaseRecord: {e}"))
            })?)
        };
    let ttl = slot_ttl_ms
        .map(|v| v as i64)
        .unwrap_or(OD1C_REFRESH_SLOT_LEASE_MS);
    let decision =
        evaluate_delegation_refresh_slot(existing.as_ref(), &holder_id, now_ms_val as i64, ttl);
    to_js_val(&decision)
}

/// Pure helper enforcing global static `inviteSecret` stripping on a serialized
/// `blue.catbird.chat.channel` Space record JSON when `od1c_enabled == true`.
#[wasm_bindgen(js_name = stripStaticInviteSecretFromChannelRecordJson)]
pub fn strip_static_invite_secret_from_channel_record_json_js(
    record_json: String,
    od1c_enabled: bool,
) -> Result<JsValue, JsValue> {
    let mut record: ChannelRecord = serde_json::from_str(&record_json)
        .map_err(|e| JsValue::from_str(&format!("invalid ChannelRecord JSON: {e}")))?;
    let changed = strip_static_invite_secret_from_channel_record(&mut record, od1c_enabled);
    let out_json = serde_json::to_string(&record)
        .map_err(|e| JsValue::from_str(&format!("serialize ChannelRecord: {e}")))?;
    to_js_val(&StripInviteSecretResult {
        record_json: out_json,
        changed,
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// Internal `WasmMlsClient` Wave 4 OD-1C Implementations
// ═══════════════════════════════════════════════════════════════════════════

impl WasmMlsClient {
    pub(crate) fn is_od1c_enforcement_enabled_impl(&self) -> Result<bool, MLSError> {
        let backend = self.require_db_mls()?.backend();
        Ok(backend
            .get_account_meta(OD1C_GLOBAL_ENABLED_META_KEY)?
            .is_some_and(|v| v == "true"))
    }

    pub(crate) fn set_od1c_enforcement_enabled_impl(&self, enabled: bool) -> Result<(), MLSError> {
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                OD1C_GLOBAL_ENABLED_META_KEY,
                if enabled { "true" } else { "false" },
                ts,
            )
        })
    }

    pub(crate) fn is_channel_od1c_enabled_impl(
        &self,
        conversation_id: &str,
    ) -> Result<bool, MLSError> {
        let cid = conversation_id.trim();
        let backend = self.require_db_mls()?.backend();
        Ok(backend
            .get_account_meta(&channel_od1c_enabled_meta_key(cid))?
            .is_some_and(|v| v == "true"))
    }

    pub(crate) fn set_channel_od1c_enabled_impl(
        &self,
        conversation_id: &str,
        enabled: bool,
    ) -> Result<(), MLSError> {
        let cid = conversation_id.trim();
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &channel_od1c_enabled_meta_key(cid),
                if enabled { "true" } else { "false" },
                ts,
            )
        })
    }

    /// Load `(workspaceBinding, od1c_active)` for `conversation_id` from server-registered
    /// `channel_workspace_binding:{cid}`, `GroupMetadataV1.workspace_binding`, or
    /// `expected_channel_binding:{cid}`.
    pub(crate) fn load_channel_od1c_binding_context(
        &self,
        conversation_id: &str,
    ) -> Result<Option<(WorkspaceBinding, bool)>, MLSError> {
        let backend = self.require_db_mls()?.backend();
        let binding_from_meta = backend
            .get_account_meta(&channel_workspace_binding_meta_key(conversation_id))?
            .and_then(|raw| serde_json::from_str::<WorkspaceBinding>(&raw).ok());
        let binding = match binding_from_meta {
            Some(b) => Some(b),
            None => backend
                .get_group_metadata(conversation_id)?
                .as_ref()
                .map(chat_wire::group_metadata_v1_from_row)
                .and_then(|m| m.workspace_binding)
                .or_else(|| {
                    backend
                        .get_account_meta(&format!("expected_channel_binding:{conversation_id}"))
                        .ok()
                        .flatten()
                        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                        .and_then(|v| {
                            Some(WorkspaceBinding {
                                group_did: v.get("groupDid")?.as_str()?.to_owned(),
                                channel_space_uri: v.get("channelSpaceUri")?.as_str()?.to_owned(),
                                channel_rkey: v.get("channelRkey")?.as_str()?.to_owned(),
                                channel_mode: "mls".to_owned(),
                                history_policy: ChannelHistoryPolicy::Shared,
                                post_policy: ChannelPostPolicy::AllMembers,
                                predecessor_conversation_id: None,
                            })
                        })
                }),
        };
        let Some(binding) = binding else {
            return Ok(None);
        };
        let global_od1c = backend
            .get_account_meta(OD1C_GLOBAL_ENABLED_META_KEY)?
            .is_some_and(|v| v == "true");
        let channel_od1c = backend
            .get_account_meta(&channel_od1c_enabled_meta_key(conversation_id))?
            .is_some_and(|v| v == "true");
        Ok(Some((binding, global_od1c || channel_od1c)))
    }

    pub(crate) fn enforce_channel_auth_retry_after_window(
        &self,
        channel_space_uri: &str,
    ) -> Result<(), MLSError> {
        let ts = now_ms();
        let lease = self
            .require_db_mls()?
            .backend()
            .get_channel_delegation_lease(&self.account_did, channel_space_uri)?;
        if let Some(row) = lease {
            if let Some(until) = row.retry_after_until_ms.filter(|u| *u > ts) {
                let remaining_secs = ((until.saturating_sub(ts) + 999) / 1_000).max(1) as u64;
                return Err(MLSError::ChannelAuthRateLimited {
                    channel_space_uri: channel_space_uri.to_owned(),
                    retry_after_seconds: remaining_secs,
                    reason: format!(
                        "RateLimitExceeded: honoring Retry-After ({remaining_secs}s remaining)"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Mint a fresh dedicated single-use `atproto-space-delegation+jwt` from the caller's PDS
    /// (`com.atproto.space.getDelegationToken`) with non-dedup headers and strict claim checks.
    pub(crate) async fn mint_channel_delegation_token_impl(
        &self,
        channel_space_uri: &str,
        group_did: &str,
    ) -> Result<String, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let parsed_group = channel_space_group_did(channel_space_uri)?;
        let bare_group = bare_did(group_did.trim());
        if parsed_group != bare_group {
            return Err(MLSError::invalid_input(format!(
                "channelSpaceUri authority `{parsed_group}` does not match groupDid `{bare_group}`"
            )));
        }
        self.enforce_channel_auth_retry_after_window(channel_space_uri)?;

        let session_token = self
            .live_session()
            .map(|(t, _)| t)
            .or_else(|| self.auth_token.borrow().clone())
            .unwrap_or_default();
        let no_dedup_id = uuid::Uuid::new_v4().hyphenated().to_string();
        let path = format!(
            "/xrpc/{GET_DELEGATION_TOKEN_NSID}?space={}",
            encode_query(channel_space_uri)
        );
        let extra_headers = [
            ("accept", "application/json"),
            ("cache-control", "no-store, no-cache, max-age=0"),
            ("pragma", "no-cache"),
            (OD1C_NO_DEDUP_HEADER, no_dedup_id.as_str()),
        ];
        let (status, resp_headers, body) = self
            .pds_get_with_headers(&session_token, &path, &extra_headers)
            .await?;

        if !(200..300).contains(&status) {
            if is_legacy_pds_spaces_unsupported(status, &body) {
                return Err(MLSError::SpacesUnsupportedByPds {
                    pds_endpoint: self.pds_base().to_owned(),
                    reason: SPACES_UNSUPPORTED_BY_PDS_MESSAGE.to_owned(),
                });
            }
            let platform_resp = PlatformHttpResponse {
                status,
                headers: resp_headers
                    .iter()
                    .map(|(name, value)| PlatformHttpHeader {
                        name: name.clone(),
                        value: value.clone(),
                    })
                    .collect(),
                body: body.clone(),
            };
            if let Some(kind) = classify_od1c_wire_error(&platform_resp) {
                if let ChannelDelegationErrorKind::RateLimitExceeded {
                    retry_after_seconds,
                } = kind
                {
                    let ts = now_ms();
                    let _ = self.require_db_mls()?.write_tx(|tx| {
                        tx.record_channel_auth_rate_limited(
                            &self.account_did,
                            channel_space_uri,
                            bare_group,
                            ts,
                            retry_after_seconds,
                        )
                        .map(|_| ())
                    });
                }
                return Err(od1c_error_to_mls_error(
                    kind,
                    channel_space_uri,
                    Some(&self.pds_base()),
                    response_error_detail(&body).as_deref(),
                ));
            }
            return Err(MLSError::Internal(format!(
                "GET {GET_DELEGATION_TOKEN_NSID} returned HTTP {status}: {}",
                String::from_utf8_lossy(&body)
            )));
        }

        #[derive(Deserialize)]
        struct Output {
            token: String,
        }
        let parsed: Output = serde_json::from_slice(&body).map_err(|e| {
            MLSError::InvalidState(format!("malformed getDelegationToken response: {e}"))
        })?;
        let expected_aud = delegation_token_audience(bare_group)?;
        let _jti = validate_delegation_jwt_claims(
            &parsed.token,
            &self.account_did,
            channel_space_uri,
            &expected_aud,
        )?;
        Ok(parsed.token)
    }

    pub(crate) async fn prepare_channel_delegation_token_for_send(
        &self,
        binding: &WorkspaceBinding,
        od1c_enabled: bool,
        force_mint: bool,
    ) -> Result<Option<String>, MLSError> {
        self.enforce_channel_auth_retry_after_window(&binding.channel_space_uri)?;
        let ts = now_ms();
        if !force_mint {
            if !od1c_enabled {
                return Ok(None);
            }
            let warm = self
                .require_db_mls()?
                .backend()
                .get_channel_delegation_lease(&self.account_did, &binding.channel_space_uri)?
                .is_some_and(|row| row.lease_expires_at_ms > ts);
            if warm {
                return Ok(None);
            }
        }
        let tok = self
            .mint_channel_delegation_token_impl(&binding.channel_space_uri, &binding.group_did)
            .await?;
        Ok(Some(tok))
    }

    /// Execute an `mls-ds` JSON POST with OD-1C delegation token attachment, proactive 270s lease,
    /// single reactive retry on `ChannelAuthorizationRequired`, `429 Retry-After` persistence
    /// (never granting stale-allow), and Policy B stale-allow outage signal detection.
    pub(crate) async fn ds_post_json_with_od1c(
        &self,
        session_token: &str,
        nsid: &str,
        body: Vec<u8>,
        od1c_ctx: Option<(&WorkspaceBinding, bool)>,
        force_mint_when_enabled: bool,
    ) -> Result<Vec<u8>, MLSError> {
        let mut attached_token = false;
        let wire_body = if let Some((binding, od1c_enabled)) = od1c_ctx {
            let force_mint = force_mint_when_enabled && od1c_enabled;
            if let Some(tok) = self
                .prepare_channel_delegation_token_for_send(binding, od1c_enabled, force_mint)
                .await?
            {
                attached_token = true;
                inject_delegation_token_into_request_json(&body, &tok)?
            } else {
                body.clone()
            }
        } else {
            body.clone()
        };

        let mut resp = self.ds_post_raw(session_token, nsid, wire_body).await?;

        // Reactive single-retry on `ChannelAuthorizationRequired` for OD-1C channels.
        if resp.status >= 400 {
            if let Some((binding, _)) = od1c_ctx {
                let platform_resp = ds_response_to_platform(&resp);
                if matches!(
                    classify_od1c_wire_error(&platform_resp),
                    Some(ChannelDelegationErrorKind::ChannelAuthorizationRequired)
                ) {
                    let ts = now_ms();
                    let _ = self.require_db_mls()?.write_tx(|tx| {
                        tx.invalidate_channel_delegation_lease(
                            &self.account_did,
                            &binding.channel_space_uri,
                            &binding.group_did,
                            ts,
                        )
                    });
                    if let Some(fresh_tok) = self
                        .prepare_channel_delegation_token_for_send(binding, true, true)
                        .await?
                    {
                        attached_token = true;
                        let retry_body =
                            inject_delegation_token_into_request_json(&body, &fresh_tok)?;
                        resp = self.ds_post_raw(session_token, nsid, retry_body).await?;
                    }
                }
            }
        }

        if resp.status >= 400 {
            if let Some((binding, _)) = od1c_ctx {
                let platform_resp = ds_response_to_platform(&resp);
                if let Some(kind) = classify_od1c_wire_error(&platform_resp) {
                    let ts = now_ms();
                    match kind {
                        ChannelDelegationErrorKind::RateLimitExceeded {
                            retry_after_seconds,
                        } => {
                            let _ = self.require_db_mls()?.write_tx(|tx| {
                                tx.record_channel_auth_rate_limited(
                                    &self.account_did,
                                    &binding.channel_space_uri,
                                    &binding.group_did,
                                    ts,
                                    retry_after_seconds,
                                )
                                .map(|_| ())
                            });
                        }
                        ChannelDelegationErrorKind::ChannelAccessDenied
                        | ChannelDelegationErrorKind::DelegationTokenRejected => {
                            let _ = self.require_db_mls()?.write_tx(|tx| {
                                tx.invalidate_channel_delegation_lease(
                                    &self.account_did,
                                    &binding.channel_space_uri,
                                    &binding.group_did,
                                    ts,
                                )
                            });
                        }
                        _ => {}
                    }
                    return Err(od1c_error_to_mls_error(
                        kind,
                        &binding.channel_space_uri,
                        None,
                        response_error_detail(&resp.body).as_deref(),
                    ));
                }
            }
            return check_ds_post_json_status(nsid, resp);
        }

        if let Some((binding, _)) = od1c_ctx {
            let ts = now_ms();
            let parsed_body = serde_json::from_slice::<Value>(&resp.body).ok();
            let platform_headers: Vec<PlatformHttpHeader> = resp
                .headers
                .iter()
                .map(|(name, value)| PlatformHttpHeader {
                    name: name.clone(),
                    value: value.clone(),
                })
                .collect();
            if parse_stale_allow_signal(&platform_headers, parsed_body.as_ref()) {
                let _ = self.require_db_mls()?.write_tx(|tx| {
                    tx.record_channel_auth_stale_allow(
                        &self.account_did,
                        &binding.channel_space_uri,
                        &binding.group_did,
                        ts,
                        None,
                    )
                    .map(|_| ())
                });
            } else if attached_token {
                let _ = self.require_db_mls()?.write_tx(|tx| {
                    tx.record_delegation_lease(
                        &self.account_did,
                        &binding.channel_space_uri,
                        &binding.group_did,
                        ts,
                        Some(OD1C_PROACTIVE_LEASE_TTL_MS),
                    )
                    .map(|_| ())
                });
            } else {
                let _ = self.require_db_mls()?.write_tx(|tx| {
                    tx.clear_channel_auth_outage_if_active(
                        &self.account_did,
                        &binding.channel_space_uri,
                        ts,
                    )
                });
            }
        }

        Ok(resp.body)
    }

    /// Submit admin-signed `setWorkspaceBinding` (`blue.catbird.chat.submitTransition`) to
    /// register or update `mls-ds`'s server-side `workspaceBinding` for an OD-1C channel.
    pub(crate) async fn set_workspace_binding_impl(
        &self,
        conversation_id: &str,
        binding: WorkspaceBinding,
    ) -> Result<SetWorkspaceBindingResult, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        validate_workspace_binding(&binding)?;
        let convo_uuid = uuid_v4(conversation_id, "conversationId")?;
        let cid = convo_uuid.hyphenated().to_string();
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;

        let (sequencer_did, prior, prior_sv) = {
            let backend = self.require_db_mls()?.backend();
            let convo = backend
                .get_conversation(&cid)?
                .ok_or_else(|| MLSError::group_not_found(&cid))?;
            let roster = stored_roster(backend, &cid)?;
            chat_wire::require_active_admin(roster.as_ref(), &self.account_did, &cid)?;

            let prior_binding = backend
                .get_account_meta(&channel_workspace_binding_meta_key(&cid))?
                .and_then(|raw| serde_json::from_str::<WorkspaceBinding>(&raw).ok())
                .or_else(|| {
                    backend
                        .get_group_metadata(&cid)
                        .ok()
                        .flatten()
                        .as_ref()
                        .map(chat_wire::group_metadata_v1_from_row)
                        .and_then(|m| m.workspace_binding)
                });
            validate_workspace_binding_transition(prior_binding.as_ref(), Some(&binding), "admin")?;

            let prior = self.load_or_build_conversation_coords(&cid)?;
            let prior_sv = prior["stateVersion"].as_i64().ok_or_else(|| {
                MLSError::Cryptography("prior coordinate missing stateVersion".into())
            })?;
            let seq_did = if convo.sequencer_did.is_empty() {
                self.home_ds_did.clone()
            } else {
                convo.sequencer_did
            };
            (seq_did, prior, prior_sv)
        };

        let mut next = prior.clone();
        let next_sv = prior_sv + 1;
        next["stateVersion"] = json!(next_sv);
        let transition_id = uuid::Uuid::new_v4().to_string();
        let signed_at = chat_wire::now_rfc3339_millis();
        let body = build_set_workspace_binding_body(
            &transition_id,
            &self.account_did,
            &canonical_dev_id,
            &derive_key_id(signer.public()),
            auth_gen,
            &prior,
            &next,
            &binding,
            &signed_at,
        )?;
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.account_did,
            &canonical_dev_id,
            Some(auth_gen),
            CanonicalOperation::SubmitTransition,
            &body,
            &signer,
        )?;
        let sent_bytes = prepared.body.unwrap_or_default();
        let sent_json: Value = serde_json::from_slice(&sent_bytes)?;
        let signed_request = &sent_json["signedRequest"];
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            signed_request,
            SignedMutationKind::SetWorkspaceBinding,
            signer.public(),
        )?;

        let nsid = prepared
            .path
            .strip_prefix("/xrpc/")
            .unwrap_or("blue.catbird.chat.submitTransition");
        let od1c_active =
            self.is_od1c_enforcement_enabled_impl()? || self.is_channel_od1c_enabled_impl(&cid)?;
        let resp_bytes = self
            .ds_post_json_with_od1c(
                &session_token,
                nsid,
                sent_bytes,
                Some((&binding, od1c_active)),
                false,
            )
            .await?;
        let answer: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| MLSError::Internal(format!("parse setWorkspaceBinding response: {e}")))?;
        let response_root = answer.get("result").unwrap_or(&answer);
        let seq = verify_own_entry_answer(response_root, &sent_json)?;
        let entry = response_root.get("entry").ok_or_else(|| {
            MLSError::Cryptography("setWorkspaceBinding answer missing entry".into())
        })?;
        if entry.get("$type").and_then(Value::as_str) != Some(SET_WORKSPACE_BINDING_ENTRY_KIND) {
            return Err(MLSError::Cryptography(
                "setWorkspaceBinding answer entry $type mismatch".into(),
            ));
        }
        self.verify_control_entry_receipt(
            &session_token,
            &sequencer_did,
            &cid,
            entry,
            &verified_body,
            &request_digest,
        )
        .await?;

        let next_str = serde_json::to_string(&next)?;
        let binding_str = serde_json::to_string(&binding)?;
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            let mut c = tx
                .get_conversation(&cid)?
                .ok_or_else(|| MLSError::group_not_found(&cid))?;
            tx.put_account_meta(&format!("conversation_coords:{cid}"), &next_str, ts)?;
            tx.put_account_meta(&channel_workspace_binding_meta_key(&cid), &binding_str, ts)?;
            tx.put_account_meta(&channel_od1c_enabled_meta_key(&cid), "true", ts)?;
            record_post_policy_in_timeline(tx, &cid, seq, binding.post_policy, ts)?;
            c.last_seq = c.last_seq.max(seq);
            c.updated_at_ms = ts;
            tx.upsert_conversation(&c)
        })?;

        Ok(SetWorkspaceBindingResult {
            conversation_id: cid,
            seq,
            state_version: next_sv,
            binding,
        })
    }

    /// Join an OD-1C workspace channel (or submit an `approvalRequired` knock keyed by
    /// `(conversationId, requesterDid)` without requiring `inviteLinkId` or `inviteSecret`).
    pub(crate) async fn join_channel_with_delegation_impl(
        &self,
        input: JoinChannelOd1cInput,
    ) -> Result<RedeemInviteLinkResult, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let convo_uuid = uuid_v4(&input.conversation_id, "conversationId")?;
        let cid = convo_uuid.hyphenated().to_string();
        let bare_seq = chat_wire::bare_sequencer_did(input.sequencer_did.trim()).to_owned();
        let parsed_group_did = channel_space_group_did(&input.channel_space_uri)?;
        let bare_group_did = bare_did(input.group_did.trim()).to_owned();
        if parsed_group_did != bare_group_did {
            return Err(MLSError::invalid_input(format!(
                "channelSpaceUri authority `{parsed_group_did}` does not match groupDid `{bare_group_did}`"
            )));
        }

        self.record_expected_channel_binding(
            &cid,
            &bare_group_did,
            &input.channel_space_uri,
            &input.channel_rkey,
            &bare_seq,
        )?;
        self.enforce_channel_auth_retry_after_window(&input.channel_space_uri)?;

        let delegation_token = self
            .mint_channel_delegation_token_impl(&input.channel_space_uri, &bare_group_did)
            .await?;

        let db = self.require_db_mls()?;
        let now_s = now_secs();
        let (kp_ref, kp_artifact) = db.write_tx(|tx| {
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let scoped_id = format!("{}#{}", self.account_did, canonical_dev_id);
            let cred_with_key = CredentialWithKey {
                credential: BasicCredential::new(scoped_id.into_bytes()).into(),
                signature_key: signer.public().into(),
            };
            let floor = self.own_partridge_floor()?;
            let bundle = catbird_mls::client::apply_partridge_leaf_ext_to_kp_builder(
                KeyPackage::builder(),
                floor.as_ref(),
            )?
            .key_package_lifetime(Lifetime::init(
                now_s.saturating_sub(60),
                now_s + INVITE_JOIN_KP_LIFETIME_SECS,
            ))
            .build(CIPHERSUITE, &provider, &signer, cred_with_key)
            .map_err(|e| MLSError::Cryptography(format!("build OD-1C channel-join KP: {e:?}")))?;
            let kp_bytes = MlsMessageOut::from(bundle.key_package().clone())
                .tls_serialize_detached()
                .map_err(|e| {
                    MLSError::Internal(format!("serialize OD-1C channel-join KP: {e:?}"))
                })?;
            let kp_ref_vec = bundle
                .key_package()
                .hash_ref(provider.crypto())
                .map_err(|e| {
                    MLSError::Cryptography(format!("OD-1C channel-join KP hash_ref: {e:?}"))
                })?
                .as_slice()
                .to_vec();
            let kp_ref: [u8; 32] = kp_ref_vec
                .try_into()
                .map_err(|_| MLSError::Cryptography("keyPackageRef must be 32 bytes".into()))?;
            let sha_b64 = STANDARD.encode(Sha256::digest(&kp_bytes));
            let artifact = json!({
                "framing": "mlsMessage",
                "contentType": "keyPackage",
                "bytes": { "$bytes": STANDARD.encode(&kp_bytes) },
                "sha256": { "$bytes": sha_b64 },
                "keyPackageRef": { "$bytes": STANDARD.encode(kp_ref) },
            });
            Ok((kp_ref, artifact))
        })?;

        let transition_id = uuid::Uuid::new_v4().to_string();
        let recovery_request_id = uuid::Uuid::new_v4().to_string();
        let signed_at = chat_wire::now_rfc3339_millis();
        let body = build_linkless_channel_redemption_body(
            &cid,
            &bare_seq,
            &transition_id,
            &self.account_did,
            &canonical_dev_id,
            &derive_key_id(signer.public()),
            auth_gen,
            &recovery_request_id,
            &STANDARD.encode(kp_ref),
            &signed_at,
        );
        let signed_request = chat_wire::sign_clean_chat_wrapper(
            &self.account_did,
            &canonical_dev_id,
            Some(auth_gen),
            CanonicalOperation::RedeemInviteLink,
            &body,
            &signer,
        )?;
        let (verified_body, request_digest) = chat_wire::verify_signed_mutation_body_and_digest(
            &signed_request,
            SignedMutationKind::InviteLinkRedemption,
            signer.public(),
        )?;

        let mut outer = serde_json::Map::new();
        outer.insert("signedRequest".to_owned(), signed_request.clone());
        outer.insert("keyPackage".to_owned(), kp_artifact);
        outer.insert("delegationToken".to_owned(), json!(delegation_token));
        if input.approval_required {
            outer.insert("approvalRequired".to_owned(), json!(true));
        }
        let submitted = Value::Object(outer);
        let wire_body = serde_json::to_vec(&submitted).map_err(|e| {
            MLSError::Internal(format!("serialize OD-1C redeemInviteLink body: {e}"))
        })?;

        let resp = self
            .ds_post_raw(
                &session_token,
                "blue.catbird.chat.redeemInviteLink",
                wire_body,
            )
            .await?;
        if resp.status >= 400 {
            let platform_resp = ds_response_to_platform(&resp);
            if let Some(kind) = classify_od1c_wire_error(&platform_resp) {
                let ts = now_ms();
                match kind {
                    ChannelDelegationErrorKind::RateLimitExceeded {
                        retry_after_seconds,
                    } => {
                        let _ = db.write_tx(|tx| {
                            tx.record_channel_auth_rate_limited(
                                &self.account_did,
                                &input.channel_space_uri,
                                &bare_group_did,
                                ts,
                                retry_after_seconds,
                            )
                            .map(|_| ())
                        });
                    }
                    ChannelDelegationErrorKind::ChannelAccessDenied
                    | ChannelDelegationErrorKind::DelegationTokenRejected => {
                        let _ = db.write_tx(|tx| {
                            tx.invalidate_channel_delegation_lease(
                                &self.account_did,
                                &input.channel_space_uri,
                                &bare_group_did,
                                ts,
                            )
                        });
                    }
                    _ => {}
                }
                return Err(od1c_error_to_mls_error(
                    kind,
                    &input.channel_space_uri,
                    None,
                    response_error_detail(&resp.body).as_deref(),
                ));
            }
            return Err(
                check_ds_post_json_status("blue.catbird.chat.redeemInviteLink", resp).unwrap_err(),
            );
        }

        let answer: Value = serde_json::from_slice(&resp.body).map_err(|e| {
            MLSError::Internal(format!("parse OD-1C redeemInviteLink response: {e}"))
        })?;
        let ts = now_ms();
        let _ = db.write_tx(|tx| {
            tx.record_delegation_lease(
                &self.account_did,
                &input.channel_space_uri,
                &bare_group_did,
                ts,
                Some(OD1C_PROACTIVE_LEASE_TTL_MS),
            )?;
            tx.put_account_meta(&channel_od1c_enabled_meta_key(&cid), "true", ts)
        });

        let outcome_str = answer["outcome"].as_str().ok_or_else(|| {
            MLSError::Cryptography("OD-1C redeemInviteLink missing outcome".into())
        })?;
        match outcome_str {
            "joinedAwaitingLeaf" => {
                let _seq = verify_own_entry_answer(&answer, &submitted)?;
                self.verify_control_entry_receipt(
                    &session_token,
                    &bare_seq,
                    &cid,
                    &answer["entry"],
                    &verified_body,
                    &request_digest,
                )
                .await?;
                let recovery_view = answer.get("recovery").ok_or_else(|| {
                    MLSError::Cryptography("joinedAwaitingLeaf answer missing recovery".into())
                })?;
                let record = chat_wire::own_leaf_recovery_record(
                    recovery_view,
                    &cid,
                    &self.account_did,
                    &canonical_dev_id,
                )?;
                if record["recoveryRequestId"].as_str() != Some(recovery_request_id.as_str()) {
                    return Err(MLSError::Cryptography(
                        "redeemInviteLink recovery view recoveryRequestId mismatch".into(),
                    ));
                }
                db.write_tx(|tx| {
                    tx.put_account_meta(
                        &chat_wire::own_leaf_recovery_key(&cid),
                        &record.to_string(),
                        ts,
                    )
                })?;
                Ok(RedeemInviteLinkResult {
                    outcome: RedeemInviteLinkOutcomeDto::JoinedAwaitingLeaf,
                    conversation_id: cid,
                    sequencer_did: bare_seq,
                    invite_link_id: String::new(),
                    recovery_request_id: Some(recovery_request_id),
                    join_request: None,
                })
            }
            "joinRequested" | "pendingApproval" => {
                let jr =
                    crate::wasm_client_invite_links::parse_and_verify_redeem_join_request_view(
                        &cid,
                        &answer["joinRequest"],
                        &verified_body,
                        kp_ref,
                        request_digest,
                    )?;
                Ok(RedeemInviteLinkResult {
                    outcome: RedeemInviteLinkOutcomeDto::JoinRequested,
                    conversation_id: cid,
                    sequencer_did: bare_seq,
                    invite_link_id: String::new(),
                    recovery_request_id: None,
                    join_request: Some(jr),
                })
            }
            "alreadyParticipant" | "alreadyMember" => Ok(RedeemInviteLinkResult {
                outcome: RedeemInviteLinkOutcomeDto::AlreadyParticipant,
                conversation_id: cid,
                sequencer_did: bare_seq,
                invite_link_id: String::new(),
                recovery_request_id: None,
                join_request: None,
            }),
            other => Err(MLSError::Cryptography(format!(
                "unexpected OD-1C redeemInviteLink outcome `{other}`"
            ))),
        }
    }

    /// Strip any legacy static `inviteSecret` from a `blue.catbird.chat.channel` Space record
    /// under OD-1C, migrating its `joinAccess` to `blue.catbird.chat.channel#delegationAccess`
    /// while preserving `approvalRequired` semantics.
    pub(crate) async fn strip_channel_invite_secret_impl(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
        channel_space_uri: &str,
        channel_rkey: &str,
    ) -> Result<ChannelRecordDto, MLSError> {
        let mut rec = self
            .ws_read_channels_in_space(host_origin, host_did, group_did, channel_space_uri)
            .await?
            .into_iter()
            .find(|(rk, _)| rk == channel_rkey)
            .map(|(_, r)| r)
            .ok_or_else(|| {
                MLSError::InvalidState(format!(
                    "channel `{channel_rkey}` not found in `{channel_space_uri}`"
                ))
            })?;
        if strip_static_invite_secret_from_channel_record(&mut rec, true) {
            let grant = self
                .ws_get_group_auth(host_origin, host_did, group_did, channel_space_uri)
                .await?;
            let _ = self
                .ws_put_space_record_as_group(
                    &grant,
                    channel_space_uri,
                    CHANNEL_COLLECTION,
                    channel_rkey,
                    &serde_json::to_value(&rec)?,
                )
                .await?;
        }
        Ok(ChannelRecordDto::from_record(
            channel_rkey.to_owned(),
            channel_space_uri.to_owned(),
            rec,
            catbird_mls::metadata::WorkspaceBindingStatus::Verified,
        ))
    }

    pub(crate) fn get_space_auth_outage_state_impl(
        &self,
        channel_space_uri: &str,
    ) -> Result<ChannelAuthOutageState, MLSError> {
        let ts = now_ms();
        let lease = self
            .require_db_mls()?
            .backend()
            .get_channel_delegation_lease(&self.account_did, channel_space_uri)?;
        Ok(compute_channel_auth_outage_state(lease.as_ref(), ts))
    }

    pub(crate) fn get_channel_auth_outage_state_impl(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelAuthOutageState, MLSError> {
        let Some((binding, _)) = self.load_channel_od1c_binding_context(conversation_id)? else {
            return Ok(ChannelAuthOutageState::default());
        };
        self.get_space_auth_outage_state_impl(&binding.channel_space_uri)
    }

    pub(crate) fn list_active_channel_auth_outages_impl(
        &self,
    ) -> Result<Vec<ChannelAuthOutageState>, MLSError> {
        let ts = now_ms();
        let leases = self
            .require_db_mls()?
            .backend()
            .list_channel_delegation_leases(&self.account_did)?;
        Ok(leases
            .iter()
            .map(|row| compute_channel_auth_outage_state(Some(row), ts))
            .filter(|state| state.active)
            .collect())
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// `WasmMlsClient` `#[wasm_bindgen]` Wave 4 OD-1C Methods
// ═══════════════════════════════════════════════════════════════════════════

#[wasm_bindgen]
impl WasmMlsClient {
    #[wasm_bindgen(js_name = setOd1cEnforcementEnabled)]
    pub fn set_od1c_enforcement_enabled(&self, enabled: bool) -> Result<(), JsValue> {
        self.set_od1c_enforcement_enabled_impl(enabled)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = isOd1cEnforcementEnabled)]
    pub fn is_od1c_enforcement_enabled(&self) -> Result<bool, JsValue> {
        self.is_od1c_enforcement_enabled_impl()
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = setChannelOd1cEnabled)]
    pub fn set_channel_od1c_enabled(
        &self,
        conversation_id: String,
        enabled: bool,
    ) -> Result<(), JsValue> {
        self.set_channel_od1c_enabled_impl(&conversation_id, enabled)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = isChannelOd1cEnabled)]
    pub fn is_channel_od1c_enabled(&self, conversation_id: String) -> Result<bool, JsValue> {
        self.is_channel_od1c_enabled_impl(&conversation_id)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = setWorkspaceBinding)]
    pub async fn set_workspace_binding(
        &self,
        conversation_id: String,
        binding_js: JsValue,
    ) -> Result<JsValue, JsValue> {
        let binding: WorkspaceBinding = serde_wasm_bindgen::from_value(binding_js)
            .map_err(|e| JsValue::from_str(&format!("invalid WorkspaceBinding: {e}")))?;
        let res = self
            .set_workspace_binding_impl(&conversation_id, binding)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&res)
    }

    #[wasm_bindgen(js_name = joinChannelWithDelegation)]
    pub async fn join_channel_with_delegation(
        &self,
        input_js: JsValue,
    ) -> Result<JsValue, JsValue> {
        let input: JoinChannelOd1cInput = serde_wasm_bindgen::from_value(input_js)
            .map_err(|e| JsValue::from_str(&format!("invalid JoinChannelOd1cInput: {e}")))?;
        let res = self
            .join_channel_with_delegation_impl(input)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&res)
    }

    #[wasm_bindgen(js_name = mintChannelDelegationToken)]
    pub async fn mint_channel_delegation_token(
        &self,
        channel_space_uri: String,
        group_did: String,
    ) -> Result<String, JsValue> {
        self.mint_channel_delegation_token_impl(&channel_space_uri, &group_did)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = stripChannelInviteSecret)]
    pub async fn strip_channel_invite_secret(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
        channel_space_uri: String,
        channel_rkey: String,
    ) -> Result<JsValue, JsValue> {
        let dto = self
            .strip_channel_invite_secret_impl(
                &group_did,
                &host_origin,
                &host_did,
                &channel_space_uri,
                &channel_rkey,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&dto)
    }

    #[wasm_bindgen(js_name = tryAcquireDelegationRefreshSlot)]
    pub fn try_acquire_delegation_refresh_slot(
        &self,
        channel_space_uri: String,
        group_did: String,
        holder_id: String,
        slot_ttl_ms: Option<f64>,
    ) -> Result<JsValue, JsValue> {
        let parsed_group = channel_space_group_did(&channel_space_uri).map_err(mls_to_js_err)?;
        let bare_group = bare_did(group_did.trim());
        if parsed_group != bare_group {
            return Err(mls_to_js_err(MLSError::invalid_input(format!(
                "channelSpaceUri authority `{parsed_group}` does not match groupDid `{bare_group}`"
            ))));
        }
        if holder_id.trim().is_empty() {
            return Err(mls_to_js_err(MLSError::invalid_input(
                "holderId must not be empty",
            )));
        }
        let ts = now_ms();
        let ttl = slot_ttl_ms
            .map(|v| v as i64)
            .unwrap_or(OD1C_REFRESH_SLOT_LEASE_MS);
        let decision = self
            .require_db_mls()
            .map_err(mls_to_js_err)?
            .write_tx(|tx| {
                tx.try_acquire_delegation_refresh_slot(
                    &self.account_did,
                    &channel_space_uri,
                    bare_group,
                    holder_id.trim(),
                    ts,
                    ttl,
                )
            })
            .map_err(mls_to_js_err)?;
        to_js_val(&decision)
    }

    #[wasm_bindgen(js_name = releaseDelegationRefreshSlot)]
    pub fn release_delegation_refresh_slot(
        &self,
        channel_space_uri: String,
        holder_id: String,
    ) -> Result<(), JsValue> {
        let ts = now_ms();
        self.require_db_mls()
            .map_err(mls_to_js_err)?
            .write_tx(|tx| {
                tx.release_delegation_refresh_slot(
                    &self.account_did,
                    &channel_space_uri,
                    holder_id.trim(),
                    ts,
                )
            })
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = recordDelegationLease)]
    pub fn record_delegation_lease(
        &self,
        channel_space_uri: String,
        group_did: String,
        lease_ttl_ms: Option<f64>,
    ) -> Result<JsValue, JsValue> {
        let parsed_group = channel_space_group_did(&channel_space_uri).map_err(mls_to_js_err)?;
        let bare_group = bare_did(group_did.trim());
        if parsed_group != bare_group {
            return Err(mls_to_js_err(MLSError::invalid_input(format!(
                "channelSpaceUri authority `{parsed_group}` does not match groupDid `{bare_group}`"
            ))));
        }
        let ts = now_ms();
        let ttl = lease_ttl_ms
            .map(|v| v as i64)
            .unwrap_or(OD1C_PROACTIVE_LEASE_TTL_MS);
        let row = self
            .require_db_mls()
            .map_err(mls_to_js_err)?
            .write_tx(|tx| {
                tx.record_delegation_lease(
                    &self.account_did,
                    &channel_space_uri,
                    bare_group,
                    ts,
                    Some(ttl),
                )
            })
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = getChannelDelegationLease)]
    pub fn get_channel_delegation_lease(
        &self,
        channel_space_uri: String,
    ) -> Result<JsValue, JsValue> {
        let row = self
            .require_db_mls()
            .map_err(mls_to_js_err)?
            .backend()
            .get_channel_delegation_lease(&self.account_did, &channel_space_uri)
            .map_err(mls_to_js_err)?;
        match row {
            Some(r) => to_js_val(&r),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    #[wasm_bindgen(js_name = getSpaceAuthOutageState)]
    pub fn get_space_auth_outage_state(
        &self,
        channel_space_uri: String,
    ) -> Result<JsValue, JsValue> {
        let state = self
            .get_space_auth_outage_state_impl(&channel_space_uri)
            .map_err(mls_to_js_err)?;
        to_js_val(&state)
    }

    #[wasm_bindgen(js_name = getChannelAuthOutageState)]
    pub fn get_channel_auth_outage_state(
        &self,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        let state = self
            .get_channel_auth_outage_state_impl(&conversation_id)
            .map_err(mls_to_js_err)?;
        to_js_val(&state)
    }

    #[wasm_bindgen(js_name = listActiveChannelAuthOutages)]
    pub fn list_active_channel_auth_outages(&self) -> Result<JsValue, JsValue> {
        let outages = self
            .list_active_channel_auth_outages_impl()
            .map_err(mls_to_js_err)?;
        to_js_val(&outages)
    }
}

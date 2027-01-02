//! Browser WASM `#[wasm_bindgen]` bindings for Atmosphere Groups Workspaces & MLS Channels
//! (`Phase 1`, Task W1-3).
//!
//! Shares all policy builders, ES256 DPoP signing, two-way binding verification,
//! `GroupRosterReconciler`, and DTO schemas with native `catbird_mls::workspaces` while
//! executing all HTTP / PDS / `group-host` calls asynchronously over browser `fetch` outside
//! `WasmAccountDb::write_tx` (`I6`, `deny(clippy::await_holding_refcell_ref)`).

#![forbid(unsafe_code)]

mod invite_rotation;
mod send_hold;

pub(crate) use send_hold::ChannelSendHolds;

use std::collections::{BTreeMap, BTreeSet};

use petrel_core::{Did, Handle, SpaceRef};
use petrel_groups::generated::org::atgrp::internal::create_group;
use petrel_groups::generated::org::atgrp::internal::defs::{
    AccountRef, JoinPolicy, MemberView, SpaceView,
};
use petrel_groups::generated::org::atgrp::internal::get_group_auth;
use petrel_groups::generated::org::atgrp::role;
use petrel_groups::policy::{decode_policy, encode_tagged_policy};
use petrel_groups::{
    GetGroupAuthResponse, GetGroupResponse, ListMembersResponse, ListSpaceRecordsResponse,
    OrgAtgrpPolicy, RedeemAdmissionResponse, SpaceRecordEntry, GET_GROUP_AUTH_NSID, GET_GROUP_NSID,
    GROUP_SERVICE_FRAGMENT, LIST_MEMBERS_NSID, LIST_SPACE_RECORDS_NSID, REDEEM_ADMISSION_NSID,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use catbird_mls::client::did_url::{bare_did, did_document_url};
use catbird_mls::client::{
    chat_wire, normalize_account_did, InviteLinkModeDto, RedeemInviteLinkResult,
};
use catbird_mls::groups::lifecycle::MemberRole;
use catbird_mls::metadata::{
    validate_workspace_binding, verify_two_way_workspace_binding, ChannelHistoryPolicy,
    ChannelPostPolicy, WorkspaceBinding, WorkspaceBindingStatus, WorkspaceSpaceRecordObservation,
    WORKSPACE_CHANNELS_SPACE_TYPE,
};
use catbird_mls::storage::driver_wasm::WasmSqlBackend;
use catbird_mls::storage::MessageRow;
use catbird_mls::workspaces::{
    build_channels_space_policy, build_workspace_space_policy, channel_post_policy_rejections_key,
    channels_space_uri, entry_authored_by_group, extract_rkey_from_at_uri, generate_tid_rkey,
    map_atgrp_roles_to_mls_role, members_space_uri, now_rfc3339_millis,
    require_personal_mls_identity, resolve_mls_actor_identity, workspace_space_uri, CategoryRecord,
    CategoryRecordDto, ChannelHistoryVisibilityRecord, ChannelJoinAccessRecord,
    ChannelReconciliationOutcome, ChannelRecord, ChannelRecordDto, CreateChannelInput,
    CreateWorkspaceInput, EnableChannelsInput, EphemeralDpopKey, GroupAuthGrant,
    GroupRosterReconciler, InitializeWorkspaceSpacesInput, InitializedWorkspaceSpaces,
    JoinAddAdmissionDecision, JoinChannelInput, JoinedGroupWithoutChannels,
    LocalChannelBindingInfo, MlsSessionRouting, PostPolicyRejectionRecord, ResolvedGroupHost,
    SessionIdentityContext, UpdateChannelCategoryInput, WorkspaceChannelSpaceDto,
    WorkspaceChannelSpaceSnapshot, WorkspaceConfigDto, WorkspaceConfigRecord,
    WorkspaceDiscoveryResult, WorkspaceDriftReport, WorkspaceMemberEntryDto,
    WorkspaceMembersSnapshot, WorkspaceSnapshotDto, WorkspaceSummary, ATGRP_DECLARATION_COLLECTION,
    ATGRP_MEMBERS_SPACE_TYPE, ATGRP_ROLE_COLLECTION, CATEGORY_COLLECTION, CHANNEL_COLLECTION,
    DEFAULT_CHANNELS_SKEY, LOCAL_BLOCKED_DIDS_META_KEY, SPACE_POLICY_COLLECTION,
    WORKSPACE_CONFIG_COLLECTION, WORKSPACE_SPACE_TYPE,
};
use catbird_mls::MLSError;

use crate::wasm_client::{mls_to_js_err, now_ms, WasmMlsClient};
use crate::wasm_client_sync::{send_bounded_http, stored_roster};
use crate::wasm_util::to_js_val;

const GET_SERVICE_AUTH_NSID: &str = "com.atproto.server.getServiceAuth";
const LIST_SPACES_NSID: &str = "com.atproto.space.listSpaces";
const CREATE_SPACE_NSID: &str = "com.atproto.space.createSpace";
const PUT_SPACE_RECORD_NSID: &str = "com.atproto.space.putRecord";
const MAX_PAGINATION_PAGES: usize = 100;
const MAX_WORKSPACE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_COMPACT_JWT_BYTES: usize = 16 * 1024;

/// Percent-encode a query parameter value (RFC 3986 unreserved characters kept raw).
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

/// Browser JSON-compatible equivalent of native `ChannelMessageRow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmChannelMessageRow {
    pub message: MessageRow,
    pub collapsed_by_local_block: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
enum JsSpaceRecordObservation {
    #[serde(rename_all = "camelCase")]
    Found {
        group_did: String,
        channel_space_uri: String,
        channel_rkey: String,
        record_conversation_id: String,
        record_sequencer_did: String,
    },
    #[serde(rename_all = "camelCase")]
    HostUnreachable {
        reason: String,
    },
    RecordDeleted,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyTwoWayBindingInput {
    conversation_id: String,
    sequencer_did: String,
    mls_binding: Option<WorkspaceBinding>,
    metadata_role_at_origin: Option<String>,
    observation: JsSpaceRecordObservation,
}

// ═══════════════════════════════════════════════════════════════════════════
// Pure Top-Level `#[wasm_bindgen]` Workspace Helpers
// ═══════════════════════════════════════════════════════════════════════════

/// Resolve how Chat should route MLS operations for an active OAuth session (`Spec §9.2`).
#[wasm_bindgen(js_name = resolveMlsActorIdentity)]
pub fn resolve_mls_actor_identity_js(session_js: JsValue) -> Result<JsValue, JsValue> {
    let session: SessionIdentityContext = serde_wasm_bindgen::from_value(session_js)
        .map_err(|e| JsValue::from_str(&format!("invalid SessionIdentityContext: {e}")))?;
    let routing = resolve_mls_actor_identity(&session).map_err(mls_to_js_err)?;
    to_js_val(&routing)
}

/// Hard guard refusing MLS enrollment / leaf operations whenever `Session.member != nil`.
#[wasm_bindgen(js_name = requirePersonalMlsIdentity)]
pub fn require_personal_mls_identity_js(session_js: JsValue) -> Result<String, JsValue> {
    let session: SessionIdentityContext = serde_wasm_bindgen::from_value(session_js)
        .map_err(|e| JsValue::from_str(&format!("invalid SessionIdentityContext: {e}")))?;
    require_personal_mls_identity(&session).map_err(mls_to_js_err)
}

/// Validate a [`WorkspaceBinding`]'s DID, Space URI authority/type, record key, and channel mode.
#[wasm_bindgen(js_name = validateWorkspaceBinding)]
pub fn validate_workspace_binding_js(binding_js: JsValue) -> Result<(), JsValue> {
    let binding: WorkspaceBinding = serde_wasm_bindgen::from_value(binding_js)
        .map_err(|e| JsValue::from_str(&format!("invalid WorkspaceBinding: {e}")))?;
    validate_workspace_binding(&binding)
        .map_err(MLSError::from)
        .map_err(mls_to_js_err)
}

/// Pure two-way binding verification between a group's `blue.catbird.chat.channel` Space record
/// and an MLS conversation's admin-signed `GroupMetadataV1.workspaceBinding`.
#[wasm_bindgen(js_name = verifyTwoWayWorkspaceBinding)]
pub fn verify_two_way_workspace_binding_js(input_js: JsValue) -> Result<JsValue, JsValue> {
    let input: VerifyTwoWayBindingInput = serde_wasm_bindgen::from_value(input_js)
        .map_err(|e| JsValue::from_str(&format!("invalid VerifyTwoWayBindingInput: {e}")))?;
    let obs = match &input.observation {
        JsSpaceRecordObservation::Found {
            group_did,
            channel_space_uri,
            channel_rkey,
            record_conversation_id,
            record_sequencer_did,
        } => WorkspaceSpaceRecordObservation::Found {
            group_did,
            channel_space_uri,
            channel_rkey,
            record_conversation_id,
            record_sequencer_did,
        },
        JsSpaceRecordObservation::HostUnreachable { reason } => {
            WorkspaceSpaceRecordObservation::HostUnreachable { reason }
        }
        JsSpaceRecordObservation::RecordDeleted => WorkspaceSpaceRecordObservation::RecordDeleted,
    };
    let status = verify_two_way_workspace_binding(
        &input.conversation_id,
        &input.sequencer_did,
        input.mls_binding.as_ref(),
        input.metadata_role_at_origin.as_deref(),
        obs,
    );
    to_js_val(&status)
}

/// Canonical Space URI for a group's `blue.catbird.chat.workspace/self` Space.
#[wasm_bindgen(js_name = workspaceSpaceUri)]
pub fn workspace_space_uri_js(group_did: String) -> String {
    workspace_space_uri(&group_did)
}

/// Canonical Space URI for a group's `blue.catbird.chat.channels/<skey>` Space.
#[wasm_bindgen(js_name = channelsSpaceUri)]
pub fn channels_space_uri_js(group_did: String, skey: String) -> String {
    channels_space_uri(&group_did, &skey)
}

// ═══════════════════════════════════════════════════════════════════════════
// Internal Helpers for `WasmMlsClient`
// ═══════════════════════════════════════════════════════════════════════════

/// Accept a group host origin only when it is a public `https://` origin with no path. Origins come
/// from DID documents and stored hints, and requests to them carry service-auth tokens.
fn safe_host_origin(origin: &str) -> Result<String, MLSError> {
    let unsafe_origin =
        |e: String| MLSError::invalid_input(format!("unsafe group host origin: {e}"));
    let normalized =
        crate::security_policy::validate_https_endpoint(origin).map_err(unsafe_origin)?;
    let parsed = url::Url::parse(&normalized).map_err(|e| unsafe_origin(e.to_string()))?;
    if !matches!(parsed.path(), "" | "/") {
        return Err(unsafe_origin("origin must not contain a path".into()));
    }
    Ok(normalized)
}

fn xrpc_url(origin: &str, nsid: &str) -> Result<String, MLSError> {
    Ok(format!("{}/xrpc/{nsid}", safe_host_origin(origin)?))
}

/// The `did:web` of an origin already accepted by [`safe_host_origin`].
fn derive_did_web_from_origin(origin: &str) -> String {
    let authority = origin.strip_prefix("https://").unwrap_or(origin);
    let authority = authority.split('/').next().unwrap_or(authority);
    format!(
        "did:web:{}",
        authority.to_ascii_lowercase().replace(':', "%3A")
    )
}

/// Service-auth audience for a group host. Group hosts are identified by the `did:web` of their
/// origin, so a token is never minted for a DID that the request's origin does not prove.
fn group_host_audience(host_origin: &str, host_did: &str) -> Result<String, MLSError> {
    let bare = bare_did(host_did);
    let expected = derive_did_web_from_origin(&safe_host_origin(host_origin)?);
    if bare != expected {
        return Err(MLSError::Cryptography(format!(
            "group host DID `{bare}` does not match origin `{expected}`"
        )));
    }
    Ok(format!("{bare}#{GROUP_SERVICE_FRAGMENT}"))
}

/// Next page's cursor, or `None` after the last page. A repeated cursor is an error, so a
/// truncated list never reads as a complete one.
fn next_page_cursor(
    nsid: &str,
    next: Option<String>,
    seen: &mut BTreeSet<String>,
) -> Result<Option<String>, MLSError> {
    let Some(next) = next.filter(|c| !c.is_empty()) else {
        return Ok(None);
    };
    if !seen.insert(next.clone()) {
        return Err(MLSError::InvalidState(format!(
            "{nsid}: pagination cursor repeated"
        )));
    }
    Ok(Some(next))
}

fn too_many_pages(nsid: &str) -> MLSError {
    MLSError::InvalidState(format!(
        "{nsid}: exceeded max pagination pages ({MAX_PAGINATION_PAGES}) with cursor remaining"
    ))
}

fn pending_invite_link_rotation_key(conversation_id: &str) -> String {
    format!("pending_invite_link_rotation:{conversation_id}")
}

fn validate_compact_jwt(token: &str, source: &str) -> Result<(), MLSError> {
    let ok = token.len() <= MAX_COMPACT_JWT_BYTES
        && token.split('.').count() == 3
        && token.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        });
    if !ok {
        return Err(MLSError::InvalidState(format!(
            "{source} returned a malformed JWT"
        )));
    }
    Ok(())
}

fn map_status_error(op: &str, status: u16, body: &[u8]) -> MLSError {
    let body_err = serde_json::from_slice::<Value>(body).ok();
    let code = body_err
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(Value::as_str);
    let msg = body_err
        .as_ref()
        .and_then(|v| v.get("message"))
        .and_then(Value::as_str);
    match status {
        401 => MLSError::AuthRequired {
            reason: format!("{op}: HTTP 401 {}", code.or(msg).unwrap_or("Unauthorized")),
        },
        403 => MLSError::NotAuthorized {
            reason: format!("{op}: HTTP 403 {}", code.or(msg).unwrap_or("Forbidden")),
        },
        500..=599 => MLSError::Transport {
            message: format!(
                "{op}: HTTP {status} {}",
                code.or(msg).unwrap_or("ServerError")
            ),
            retryable: true,
            status: Some(status),
        },
        _ => MLSError::InvalidState(format!(
            "{op}: HTTP {status} {}{}",
            code.unwrap_or("RequestFailed"),
            msg.map(|m| format!(": {m}")).unwrap_or_default()
        )),
    }
}

fn is_dpop_nonce_challenge(
    status: u16,
    dpop_nonce: Option<&str>,
    www_auth: Option<&str>,
    body: &[u8],
) -> bool {
    if !matches!(status, 400 | 401) || dpop_nonce.is_none() {
        return false;
    }
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        if matches!(
            v.get("error").and_then(Value::as_str),
            Some("use_dpop_nonce" | "UseDpopNonce")
        ) {
            return true;
        }
    }
    www_auth.is_some_and(|w| w.contains("use_dpop_nonce"))
}

/// A rolling window only means something for shared history. An out-of-range window is left for
/// `validate_workspace_binding` to refuse, so it never turns into sharing everything.
fn rolling_days_for_policy(policy: ChannelHistoryPolicy, days: Option<u32>) -> Option<u32> {
    match policy {
        ChannelHistoryPolicy::Shared => days,
        ChannelHistoryPolicy::FromJoin => None,
    }
}

impl WasmMlsClient {
    pub(crate) fn require_personal_session_for_mls_ops(&self) -> Result<(), MLSError> {
        let approving_member_did = self.session_member_did.borrow().clone();
        let _ = require_personal_mls_identity(&SessionIdentityContext {
            session_did: self.account_did.clone(),
            approving_member_did,
        })?;
        Ok(())
    }

    pub(crate) fn set_session_member_did_impl(
        &self,
        approving_member_did: Option<String>,
    ) -> Result<(), MLSError> {
        let normalized = match approving_member_did.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(normalize_account_did(raw)?),
            _ => None,
        };
        *self.session_member_did.borrow_mut() = normalized;
        Ok(())
    }

    fn require_workspace_session_token(&self) -> Result<String, MLSError> {
        if self.petrel_auth.borrow().is_some() {
            return Ok(String::new());
        }
        self.auth_token
            .borrow()
            .as_ref()
            .map(|t| t.as_str().to_owned())
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| MLSError::AuthRequired {
                reason: "Not authenticated: attach Petrel auth or call setAuthToken first".into(),
            })
    }

    async fn mint_workspace_service_auth(
        &self,
        audience: &str,
        lxm: &str,
    ) -> Result<String, MLSError> {
        // Clone and drop RefCell borrow strictly before any `.await`.
        let petrel_auth = self.petrel_auth.borrow().clone();
        if let Some(auth) = petrel_auth {
            let token = auth
                .service_token(&self.account_did, audience, lxm)
                .await
                .map_err(|reason| MLSError::AuthRequired { reason })?;
            validate_compact_jwt(&token, "getServiceAuth")?;
            return Ok(token);
        }
        let session_token = self.require_workspace_session_token()?;
        let path = format!(
            "/xrpc/{GET_SERVICE_AUTH_NSID}?aud={}&lxm={}",
            encode_query(audience),
            encode_query(lxm)
        );
        let (status, _, body) = self.pds_get(&session_token, &path).await?;
        if !(200..300).contains(&status) {
            return Err(map_status_error("getServiceAuth", status, &body));
        }
        #[derive(Deserialize)]
        struct Output {
            token: String,
        }
        let parsed: Output = serde_json::from_slice(&body).map_err(|e| {
            MLSError::InvalidState(format!("malformed getServiceAuth response: {e}"))
        })?;
        validate_compact_jwt(&parsed.token, "getServiceAuth")?;
        Ok(parsed.token)
    }

    async fn fetch_url_json_bounded(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<(u16, Option<String>, Option<String>, Vec<u8>), MLSError> {
        let out = send_bounded_http(
            req,
            MAX_WORKSPACE_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Transport {
            message: format!("workspace HTTP request failed: {e}"),
            retryable: true,
            status: None,
        })?;
        let header = |wanted: &str| {
            out.headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                .map(|(_, value)| value.clone())
        };
        let (dpop_nonce, www_auth) = (header("dpop-nonce"), header("www-authenticate"));
        Ok((out.status, dpop_nonce, www_auth, out.body))
    }

    async fn ws_redeem_admission(
        &self,
        host_origin: &str,
        host_did: &str,
        admission_token: &str,
    ) -> Result<RedeemAdmissionResponse, MLSError> {
        if admission_token.trim().is_empty() {
            return Err(MLSError::invalid_input(
                "admission_token must not be empty when provided",
            ));
        }
        let audience = group_host_audience(host_origin, host_did)?;
        let svc_jwt = self
            .mint_workspace_service_auth(&audience, REDEEM_ADMISSION_NSID)
            .await?;
        let url = xrpc_url(host_origin, REDEEM_ADMISSION_NSID)?;
        let payload = serde_json::to_vec(&json!({ "token": admission_token }))?;
        let (status, _, _, body) = self
            .fetch_url_json_bounded(
                self.http
                    .post(&url)
                    .header("authorization", format!("Bearer {svc_jwt}"))
                    .header("content-type", "application/json")
                    .header("accept", "application/json")
                    .body(payload),
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(map_status_error(REDEEM_ADMISSION_NSID, status, &body));
        }
        serde_json::from_slice(&body)
            .map_err(|e| MLSError::InvalidState(format!("parse redeemAdmission response: {e}")))
    }

    async fn ws_create_group(
        &self,
        host_origin: &str,
        host_did: &str,
        input: &CreateWorkspaceInput,
    ) -> Result<String, MLSError> {
        if input.display_name.trim().is_empty() {
            return Err(MLSError::invalid_input("display_name must not be empty"));
        }
        let handle = Handle::parse(input.handle.trim())
            .map_err(|e| MLSError::invalid_input(format!("invalid group handle: {e}")))?;

        if let Some(ref admission_token) = input.admission_token {
            self.ws_redeem_admission(host_origin, host_did, admission_token)
                .await?;
        }

        let mut req_input = create_group::Input::new(handle, input.display_name.clone());
        req_input.description = input.description.clone();
        req_input.meta_public_read = input.meta_public_read;
        if let Some(ref policy_str) = input.join_policy {
            req_input.join_policy = Some(match policy_str.as_str() {
                "open" => JoinPolicy::Open,
                "approval" => JoinPolicy::Approval,
                "invite" => JoinPolicy::Invite,
                other => {
                    return Err(MLSError::invalid_input(format!(
                        "invalid join_policy `{other}`"
                    )))
                }
            });
        }
        if !input.stewards.is_empty() {
            let mut accounts = Vec::with_capacity(input.stewards.len());
            for s in &input.stewards {
                let parsed = Did::parse(s.trim()).map_err(|e| {
                    MLSError::invalid_input(format!("invalid steward DID `{s}`: {e}"))
                })?;
                accounts.push(AccountRef::new(parsed));
            }
            req_input.stewards = Some(accounts);
        }

        let audience = group_host_audience(host_origin, host_did)?;
        let svc_jwt = self
            .mint_workspace_service_auth(&audience, create_group::NSID)
            .await?;
        let url = xrpc_url(host_origin, create_group::NSID)?;
        let payload = serde_json::to_vec(&req_input)?;
        let (status, _, _, body) = self
            .fetch_url_json_bounded(
                self.http
                    .post(&url)
                    .header("authorization", format!("Bearer {svc_jwt}"))
                    .header("content-type", "application/json")
                    .header("accept", "application/json")
                    .body(payload),
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(map_status_error(create_group::NSID, status, &body));
        }
        let output: create_group::Output = serde_json::from_slice(&body)
            .map_err(|e| MLSError::InvalidState(format!("parse createGroup response: {e}")))?;
        if output.did.as_str() == self.account_did {
            return Err(MLSError::InvalidState(
                "group-host returned founder DID as group DID".into(),
            ));
        }
        Ok(output.did.as_str().to_owned())
    }

    pub(crate) async fn ws_get_group_auth(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        space_uri: &str,
    ) -> Result<GroupAuthGrant, MLSError> {
        let parsed_group = Did::parse(group_did)
            .map_err(|e| MLSError::invalid_input(format!("invalid groupDid `{group_did}`: {e}")))?;
        let parsed_space = SpaceRef::parse(space_uri).map_err(|e| {
            MLSError::invalid_input(format!("invalid space URI `{space_uri}`: {e}"))
        })?;
        let req_input = get_group_auth::Input::new(parsed_group, parsed_space);
        let payload = serde_json::to_vec(&req_input)?;
        let audience = group_host_audience(host_origin, host_did)?;
        let url = xrpc_url(host_origin, GET_GROUP_AUTH_NSID)?;
        let dpop_key = EphemeralDpopKey::generate()?;

        let mut nonce: Option<String> = None;
        for attempt in 0..2 {
            let svc_jwt = self
                .mint_workspace_service_auth(&audience, GET_GROUP_AUTH_NSID)
                .await?;
            let proof = dpop_key.sign_proof("POST", &url, None, nonce.as_deref())?;
            let (status, dpop_nonce, www_auth, body) = self
                .fetch_url_json_bounded(
                    self.http
                        .post(&url)
                        .header("authorization", format!("Bearer {svc_jwt}"))
                        .header("dpop", proof)
                        .header("content-type", "application/json")
                        .header("accept", "application/json")
                        .body(payload.clone()),
                )
                .await?;
            if attempt == 0
                && is_dpop_nonce_challenge(
                    status,
                    dpop_nonce.as_deref(),
                    www_auth.as_deref(),
                    &body,
                )
            {
                nonce = dpop_nonce;
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(map_status_error(GET_GROUP_AUTH_NSID, status, &body));
            }
            let output: GetGroupAuthResponse = serde_json::from_slice(&body)
                .map_err(|e| MLSError::InvalidState(format!("parse getGroupAuth response: {e}")))?;
            if output.did.as_str() != group_did {
                return Err(MLSError::InvalidState(format!(
                    "getGroupAuth returned mismatched group DID `{}` (expected `{group_did}`)",
                    output.did.as_str()
                )));
            }
            return Ok(GroupAuthGrant {
                group_did: output.did.as_str().to_owned(),
                access_jwt: zeroize::Zeroizing::new(output.access_jwt),
                pds_origin: output.pds.trim_end_matches('/').to_owned(),
                scope: output.scope,
                expires_at: output.expires_at.to_string(),
                collections: output
                    .collections
                    .into_iter()
                    .map(|c| c.collection)
                    .collect(),
                dpop_key,
            });
        }
        Err(MLSError::Transport {
            message: "getGroupAuth DPoP nonce retry exhausted".into(),
            retryable: true,
            status: Some(400),
        })
    }

    async fn ws_post_as_group(
        &self,
        grant: &GroupAuthGrant,
        nsid: &str,
        body_json: &Value,
    ) -> Result<Value, MLSError> {
        let url = xrpc_url(&grant.pds_origin, nsid)?;
        let payload = serde_json::to_vec(body_json)?;
        let mut nonce: Option<String> = None;
        for attempt in 0..2 {
            let proof = grant.dpop_key.sign_proof(
                "POST",
                &url,
                Some(&grant.access_jwt),
                nonce.as_deref(),
            )?;
            let (status, dpop_nonce, www_auth, body) = self
                .fetch_url_json_bounded(
                    self.http
                        .post(&url)
                        .header(
                            "authorization",
                            format!("DPoP {}", grant.access_jwt.as_str()),
                        )
                        .header("dpop", proof)
                        .header("content-type", "application/json")
                        .header("accept", "application/json")
                        .body(payload.clone()),
                )
                .await?;
            if attempt == 0
                && is_dpop_nonce_challenge(
                    status,
                    dpop_nonce.as_deref(),
                    www_auth.as_deref(),
                    &body,
                )
            {
                nonce = dpop_nonce;
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(map_status_error(nsid, status, &body));
            }
            if body.is_empty() {
                return Ok(json!({}));
            }
            return serde_json::from_slice(&body)
                .map_err(|e| MLSError::InvalidState(format!("parse {nsid} response: {e}")));
        }
        Err(MLSError::Transport {
            message: format!("{nsid} DPoP nonce retry exhausted"),
            retryable: true,
            status: Some(400),
        })
    }

    async fn ws_create_space_as_group(
        &self,
        grant: &GroupAuthGrant,
        space_type: &str,
        skey: &str,
        policy: &OrgAtgrpPolicy,
    ) -> Result<String, MLSError> {
        let tagged = encode_tagged_policy(policy)
            .map_err(|e| MLSError::invalid_input(format!("encode org.atgrp.policy: {e}")))?;
        let policy_json: Value = serde_json::from_slice(
            &petrel_core::to_json(&tagged)
                .map_err(|e| MLSError::Internal(format!("serialize policy JSON: {e}")))?,
        )?;
        let space_uri = format!("at:space/{}/{space_type}/{skey}", grant.group_did);
        let body = json!({
            "spaceType": space_type,
            "skey": skey,
            "policy": policy_json,
        });
        let resp = self
            .ws_post_as_group(grant, CREATE_SPACE_NSID, &body)
            .await?;
        Ok(resp
            .get("uri")
            .or_else(|| resp.get("space"))
            .and_then(Value::as_str)
            .unwrap_or(&space_uri)
            .to_owned())
    }

    pub(crate) async fn ws_put_space_record_as_group(
        &self,
        grant: &GroupAuthGrant,
        space_uri: &str,
        collection: &str,
        rkey: &str,
        record: &Value,
    ) -> Result<Value, MLSError> {
        let body = json!({
            "repo": grant.group_did,
            "space": space_uri,
            "collection": collection,
            "rkey": rkey,
            "record": record,
        });
        self.ws_post_as_group(grant, PUT_SPACE_RECORD_NSID, &body)
            .await
    }

    async fn ws_get_group_host_json(
        &self,
        host_origin: &str,
        host_did: &str,
        nsid: &str,
        params: &[(&str, &str)],
    ) -> Result<(u16, Vec<u8>), MLSError> {
        let audience = group_host_audience(host_origin, host_did)?;
        let svc_jwt = self.mint_workspace_service_auth(&audience, nsid).await?;
        let mut url = xrpc_url(host_origin, nsid)?;
        if !params.is_empty() {
            url.push('?');
            for (idx, (k, v)) in params.iter().enumerate() {
                if idx > 0 {
                    url.push('&');
                }
                url.push_str(&encode_query(k));
                url.push('=');
                url.push_str(&encode_query(v));
            }
        }
        let (status, _, _, body) = self
            .fetch_url_json_bounded(
                self.http
                    .get(&url)
                    .header("authorization", format!("Bearer {svc_jwt}"))
                    .header("accept", "application/json"),
            )
            .await?;
        Ok((status, body))
    }

    async fn ws_get_group(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<GetGroupResponse, MLSError> {
        let (status, body) = self
            .ws_get_group_host_json(
                host_origin,
                host_did,
                GET_GROUP_NSID,
                &[("group", group_did)],
            )
            .await?;
        if !(200..300).contains(&status) {
            return Err(map_status_error(GET_GROUP_NSID, status, &body));
        }
        serde_json::from_slice(&body)
            .map_err(|e| MLSError::InvalidState(format!("parse getGroup response: {e}")))
    }

    async fn ws_list_members(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<Vec<MemberView>, MLSError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        for _ in 0..MAX_PAGINATION_PAGES {
            let mut params: Vec<(&str, &str)> = vec![("group", group_did), ("limit", "100")];
            if let Some(ref c) = cursor {
                params.push(("cursor", c.as_str()));
            }
            let (status, body) = self
                .ws_get_group_host_json(host_origin, host_did, LIST_MEMBERS_NSID, &params)
                .await?;
            if !(200..300).contains(&status) {
                return Err(map_status_error(LIST_MEMBERS_NSID, status, &body));
            }
            let page: ListMembersResponse = serde_json::from_slice(&body)
                .map_err(|e| MLSError::InvalidState(format!("parse listMembers response: {e}")))?;
            all.extend(page.members);
            cursor = next_page_cursor(LIST_MEMBERS_NSID, page.cursor, &mut seen_cursors)?;
            if cursor.is_none() {
                return Ok(all);
            }
        }
        Err(too_many_pages(LIST_MEMBERS_NSID))
    }

    async fn ws_list_space_records(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        space_uri: &str,
        collection: Option<&str>,
    ) -> Result<Vec<SpaceRecordEntry>, MLSError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        for _ in 0..MAX_PAGINATION_PAGES {
            let mut params: Vec<(&str, &str)> =
                vec![("group", group_did), ("space", space_uri), ("limit", "100")];
            if let Some(col) = collection {
                params.push(("collection", col));
            }
            if let Some(ref c) = cursor {
                params.push(("cursor", c.as_str()));
            }
            let (status, body) = self
                .ws_get_group_host_json(host_origin, host_did, LIST_SPACE_RECORDS_NSID, &params)
                .await?;
            if !(200..300).contains(&status) {
                return Err(map_status_error(LIST_SPACE_RECORDS_NSID, status, &body));
            }
            let page: ListSpaceRecordsResponse = serde_json::from_slice(&body).map_err(|e| {
                MLSError::InvalidState(format!("parse listSpaceRecords response: {e}"))
            })?;
            all.extend(page.records);
            cursor = next_page_cursor(LIST_SPACE_RECORDS_NSID, page.cursor, &mut seen_cursors)?;
            if cursor.is_none() {
                return Ok(all);
            }
        }
        Err(too_many_pages(LIST_SPACE_RECORDS_NSID))
    }

    async fn ws_fetch_space_policy(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        space_uri: &str,
    ) -> Result<OrgAtgrpPolicy, MLSError> {
        if let Ok(group_resp) = self.ws_get_group(host_origin, host_did, group_did).await {
            if let Some(spaces) = group_resp.spaces {
                if let Some(found) = spaces
                    .into_iter()
                    .find(|s| s.uri.as_str() == space_uri)
                    .and_then(|s| s.policy)
                {
                    return Ok(*found);
                }
            }
        }
        let records = self
            .ws_list_space_records(
                host_origin,
                host_did,
                group_did,
                space_uri,
                Some(SPACE_POLICY_COLLECTION),
            )
            .await?;
        let entry = records
            .into_iter()
            .find(|entry| entry_authored_by_group(entry, group_did))
            .ok_or_else(|| {
                MLSError::InvalidState(format!("space policy record missing for `{space_uri}`"))
            })?;
        decode_policy(entry.value).map_err(|e| {
            MLSError::InvalidState(format!("decode space policy for `{space_uri}`: {e}"))
        })
    }

    async fn ws_fetch_group_role_definitions(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<BTreeMap<String, role::Role>, MLSError> {
        let members_uri = members_space_uri(group_did);
        let records = self
            .ws_list_space_records(
                host_origin,
                host_did,
                group_did,
                &members_uri,
                Some(ATGRP_ROLE_COLLECTION),
            )
            .await?;
        let mut roles = BTreeMap::new();
        for entry in records {
            if !entry_authored_by_group(&entry, group_did) {
                continue;
            }
            if let Some(rkey) = extract_rkey_from_at_uri(&entry.uri) {
                if let Ok(parsed) = <role::Role as petrel_core::FromValue>::from_value(entry.value)
                {
                    roles.insert(rkey.to_owned(), parsed);
                }
            }
        }
        Ok(roles)
    }

    async fn ws_discover_joined_group_dids(&self) -> Result<Vec<String>, MLSError> {
        #[derive(Deserialize)]
        struct ListedSpace {
            #[serde(default)]
            uri: Option<String>,
            #[serde(default)]
            space: Option<String>,
        }
        #[derive(Deserialize)]
        struct ListSpacesOutput {
            #[serde(default)]
            spaces: Vec<ListedSpace>,
            #[serde(default)]
            cursor: Option<String>,
        }
        let session_token = self.require_workspace_session_token()?;
        let mut dids = BTreeSet::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = BTreeSet::new();
        for _ in 0..MAX_PAGINATION_PAGES {
            let mut path = format!(
                "/xrpc/{LIST_SPACES_NSID}?spaceType={}&limit=100",
                encode_query(ATGRP_MEMBERS_SPACE_TYPE)
            );
            if let Some(ref c) = cursor {
                path.push_str("&cursor=");
                path.push_str(&encode_query(c));
            }
            let (status, _, body) = self.pds_get(&session_token, &path).await?;
            if !(200..300).contains(&status) {
                return Err(map_status_error(LIST_SPACES_NSID, status, &body));
            }
            let page: ListSpacesOutput = serde_json::from_slice(&body)
                .map_err(|e| MLSError::InvalidState(format!("parse listSpaces response: {e}")))?;
            for item in page.spaces {
                let raw_uri = item.uri.or(item.space).unwrap_or_default();
                if let Ok(parsed) = SpaceRef::parse(&raw_uri) {
                    if parsed.space_type().as_str() == ATGRP_MEMBERS_SPACE_TYPE {
                        dids.insert(parsed.space_did().as_str().to_owned());
                    }
                }
            }
            cursor = next_page_cursor(LIST_SPACES_NSID, page.cursor, &mut seen_cursors)?;
            if cursor.is_none() {
                return Ok(dids.into_iter().collect());
            }
        }
        Err(too_many_pages(LIST_SPACES_NSID))
    }

    async fn ws_resolve_group_host(&self, group_did: &str) -> Result<ResolvedGroupHost, MLSError> {
        let doc_url = did_document_url(bare_did(group_did)).map_err(MLSError::invalid_input)?;
        let out = send_bounded_http(
            self.http.get(&doc_url).header("accept", "application/json"),
            MAX_WORKSPACE_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Transport {
            message: format!("resolveGroupDid failed: {e}"),
            retryable: true,
            status: None,
        })?;
        if !(200..300).contains(&out.status) {
            return Err(map_status_error("resolveGroupDid", out.status, &out.body));
        }
        let doc: Value = serde_json::from_slice(&out.body)
            .map_err(|e| MLSError::InvalidState(format!("parse group DID document: {e}")))?;
        if doc.get("id").and_then(Value::as_str) != Some(bare_did(group_did)) {
            return Err(MLSError::Cryptography(format!(
                "group DID document id mismatch for `{group_did}`"
            )));
        }
        let host_origin = doc
            .get("service")
            .and_then(Value::as_array)
            .and_then(|services| {
                services.iter().find(|svc| {
                    let id = svc.get("id").and_then(Value::as_str).unwrap_or_default();
                    (id == "#atproto_pds" || id.ends_with("#atproto_pds"))
                        && svc.get("type").and_then(Value::as_str)
                            == Some("AtprotoPersonalDataServer")
                })
            })
            .and_then(|svc| svc.get("serviceEndpoint"))
            .and_then(Value::as_str)
            .map(|s| s.trim_end_matches('/').to_owned())
            .ok_or_else(|| {
                MLSError::InvalidState(format!(
                    "group DID `{group_did}` document missing #atproto_pds serviceEndpoint"
                ))
            })?;
        let host_origin = safe_host_origin(&host_origin)?;
        let expected_did = derive_did_web_from_origin(&host_origin);

        let wk_url = format!("{host_origin}/.well-known/did.json");
        let host_did = match send_bounded_http(
            self.http.get(&wk_url).header("accept", "application/json"),
            256 * 1024,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                let doc: Value = serde_json::from_slice(&resp.body)
                    .map_err(|e| MLSError::Cryptography(format!("parse host did.json: {e}")))?;
                match doc
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| id.starts_with("did:"))
                {
                    Some(found) if bare_did(found) != expected_did => {
                        return Err(MLSError::Cryptography(format!(
                            "group host did.json id `{found}` does not match origin `{expected_did}`"
                        )));
                    }
                    Some(found) => found.to_owned(),
                    None => expected_did,
                }
            }
            _ => expected_did,
        };
        Ok(ResolvedGroupHost {
            host_origin,
            host_did,
        })
    }

    async fn ws_read_workspace_config(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<Option<WorkspaceConfigRecord>, MLSError> {
        let ws_uri = workspace_space_uri(group_did);
        let records = match self
            .ws_list_space_records(
                host_origin,
                host_did,
                group_did,
                &ws_uri,
                Some(WORKSPACE_CONFIG_COLLECTION),
            )
            .await
        {
            Ok(recs) => recs,
            Err(MLSError::InvalidState(ref code))
                if code.contains("SpaceNotFound")
                    || code.contains("NotFound")
                    || code.contains("404") =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        for entry in records {
            if !entry_authored_by_group(&entry, group_did) {
                continue;
            }
            if extract_rkey_from_at_uri(&entry.uri) == Some("self") {
                let raw = petrel_core::to_json(&entry.value)
                    .map_err(|e| MLSError::Internal(format!("encode workspaceConfig JSON: {e}")))?;
                let config: WorkspaceConfigRecord = serde_json::from_slice(&raw).map_err(|e| {
                    MLSError::InvalidState(format!("decode workspaceConfig record: {e}"))
                })?;
                return Ok(Some(config));
            }
        }
        Ok(None)
    }

    async fn ws_read_categories(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<Vec<(String, CategoryRecord)>, MLSError> {
        let ws_uri = workspace_space_uri(group_did);
        let records = self
            .ws_list_space_records(
                host_origin,
                host_did,
                group_did,
                &ws_uri,
                Some(CATEGORY_COLLECTION),
            )
            .await?;
        let mut out = Vec::with_capacity(records.len());
        for entry in records {
            if !entry_authored_by_group(&entry, group_did) {
                continue;
            }
            let Some(rkey) = extract_rkey_from_at_uri(&entry.uri) else {
                continue;
            };
            let raw = petrel_core::to_json(&entry.value)
                .map_err(|e| MLSError::Internal(format!("encode category JSON: {e}")))?;
            let rec: CategoryRecord = serde_json::from_slice(&raw)
                .map_err(|e| MLSError::InvalidState(format!("decode category record: {e}")))?;
            out.push((rkey.to_owned(), rec));
        }
        out.sort_by(|a, b| a.1.order.cmp(&b.1.order).then_with(|| a.0.cmp(&b.0)));
        Ok(out)
    }

    pub(crate) async fn ws_read_channels_in_space(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        channel_space_uri: &str,
    ) -> Result<Vec<(String, ChannelRecord)>, MLSError> {
        let records = self
            .ws_list_space_records(
                host_origin,
                host_did,
                group_did,
                channel_space_uri,
                Some(CHANNEL_COLLECTION),
            )
            .await?;
        let mut out = Vec::with_capacity(records.len());
        for entry in records {
            if !entry_authored_by_group(&entry, group_did) {
                continue;
            }
            let Some(rkey) = extract_rkey_from_at_uri(&entry.uri) else {
                continue;
            };
            let raw = petrel_core::to_json(&entry.value)
                .map_err(|e| MLSError::Internal(format!("encode channel JSON: {e}")))?;
            let rec: ChannelRecord = serde_json::from_slice(&raw)
                .map_err(|e| MLSError::InvalidState(format!("decode channel record: {e}")))?;
            out.push((rkey.to_owned(), rec));
        }
        out.sort_by(|a, b| a.1.order.cmp(&b.1.order).then_with(|| a.0.cmp(&b.0)));
        Ok(out)
    }

    async fn ws_list_channel_spaces(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
    ) -> Result<Vec<SpaceView>, MLSError> {
        let group = self.ws_get_group(host_origin, host_did, group_did).await?;
        let spaces = group
            .spaces
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.space_type.as_str() == WORKSPACE_CHANNELS_SPACE_TYPE)
            .collect();
        Ok(spaces)
    }

    fn collect_local_channel_bindings(&self) -> BTreeMap<String, LocalChannelBindingInfo> {
        let mut out = BTreeMap::new();
        let Ok(db) = self.require_db_mls() else {
            return out;
        };
        let backend = db.backend();
        let Ok(convos) = backend.list_conversations(None, 2_000) else {
            return out;
        };
        for convo in convos {
            let Ok((Some(binding), role_at_origin, sequencer_did)) =
                self.load_channel_binding_and_sequencer(&convo.conversation_id)
            else {
                continue;
            };
            out.insert(
                convo.conversation_id,
                LocalChannelBindingInfo {
                    workspace_binding: Some(binding),
                    role_at_origin,
                    sequencer_did,
                },
            );
        }
        out
    }

    pub(crate) fn load_channel_binding_and_sequencer(
        &self,
        conversation_id: &str,
    ) -> Result<(Option<WorkspaceBinding>, Option<String>, String), MLSError> {
        let backend = self.require_db_mls()?.backend();
        let convo = backend
            .get_conversation(conversation_id)?
            .ok_or_else(|| MLSError::group_not_found(conversation_id))?;
        let binding = crate::wasm_client_sync::stored_workspace_binding(backend, conversation_id)?;
        // `channel_workspace_binding:{cid}` is written only after an admin's `createConversation` or
        // `setWorkspaceBinding` was verified in the control log.
        let registered_by_admin = backend
            .get_account_meta(
                &catbird_mls::workspaces::channel_workspace_binding_meta_key(conversation_id),
            )?
            .is_some_and(|raw| serde_json::from_str::<WorkspaceBinding>(&raw).is_ok());
        let role_at_origin = if registered_by_admin {
            Some("admin".to_owned())
        } else {
            backend
                .get_account_meta(&format!("metadata_snapshot_json:{conversation_id}"))?
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .and_then(|v| chat_wire::metadata_snapshot_role_at_origin(&v).map(str::to_owned))
        };
        let sequencer_did = if convo.sequencer_did.is_empty() {
            self.home_ds_did.clone()
        } else {
            convo.sequencer_did
        };
        Ok((binding, role_at_origin, sequencer_did))
    }

    fn active_mls_role_map(
        &self,
        conversation_id: &str,
    ) -> Result<BTreeMap<String, MemberRole>, MLSError> {
        let backend = self.require_db_mls()?.backend();
        let Some(roster) = stored_roster(backend, conversation_id)? else {
            return Err(MLSError::RosterUnverified {
                conversation_id: conversation_id.to_owned(),
            });
        };
        let mut map = BTreeMap::new();
        if let Some(obj) = roster.as_object() {
            for (did, row) in obj {
                if row["status"].as_str() == Some("active") {
                    let role = row["role"]
                        .as_str()
                        .and_then(|r| MemberRole::from_wire_str(r).ok())
                        .unwrap_or(MemberRole::Member);
                    map.insert(did.clone(), role);
                }
            }
        }
        Ok(map)
    }

    /// The cached group host, while it is fresh (`WORKSPACE_HOST_HINT_TTL_MS`).
    fn load_workspace_host_hint(
        &self,
        group_did: &str,
    ) -> Result<Option<(String, String)>, MLSError> {
        const WORKSPACE_HOST_HINT_TTL_MS: i64 = 15 * 60 * 1_000;
        const MAX_FUTURE_SKEW_MS: i64 = 60 * 1_000;
        let backend = self.require_db_mls()?.backend();
        let Some(hint) = backend
            .get_account_meta(&format!("workspace_host_hint:{group_did}"))?
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        else {
            return Ok(None);
        };
        let (Some(origin), Some(did), Some(cached_at)) = (
            hint["hostOrigin"].as_str(),
            hint["hostDid"].as_str().filter(|did| !did.is_empty()),
            hint["cachedAtMs"].as_i64(),
        ) else {
            return Ok(None);
        };
        let now = now_ms();
        if now.saturating_sub(cached_at) >= WORKSPACE_HOST_HINT_TTL_MS
            || cached_at.saturating_sub(now) > MAX_FUTURE_SKEW_MS
        {
            return Ok(None);
        }
        Ok(safe_host_origin(origin)
            .ok()
            .map(|origin| (origin, did.to_owned())))
    }

    fn store_workspace_host_hint(
        &self,
        group_did: &str,
        host_origin: &str,
        host_did: &str,
    ) -> Result<(), MLSError> {
        let ts = now_ms();
        let payload = serde_json::to_string(&json!({
            "hostOrigin": safe_host_origin(host_origin)?,
            "hostDid": host_did.trim(),
            "cachedAtMs": ts,
        }))?;
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(&format!("workspace_host_hint:{group_did}"), &payload, ts)
        })
    }

    fn mark_invite_link_rotation_pending(&self, conversation_id: &str) -> Result<(), MLSError> {
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &pending_invite_link_rotation_key(conversation_id),
                "1",
                now_ms(),
            )
        })
    }

    fn is_invite_link_rotation_pending(&self, conversation_id: &str) -> Result<bool, MLSError> {
        Ok(self
            .require_db_mls()?
            .backend()
            .get_account_meta(&pending_invite_link_rotation_key(conversation_id))?
            .is_some())
    }

    fn clear_invite_link_rotation_pending(&self, conversation_id: &str) -> Result<(), MLSError> {
        self.require_db_mls()?.write_tx(|tx| {
            tx.delete_account_meta(&pending_invite_link_rotation_key(conversation_id))
        })
    }

    /// Whether `requester_did` may be added to `conversation_id`'s MLS group. Everyone may be added
    /// to a conversation that is not a workspace channel; a channel admits only current workspace
    /// members its Space policy lets read it, and one with no readable binding admits nobody.
    pub(crate) async fn workspace_admits_add(
        &self,
        conversation_id: &str,
        requester_did: &str,
    ) -> Result<bool, MLSError> {
        let is_channel = self
            .require_db_mls()?
            .backend()
            .get_account_meta(&crate::security_policy::conversation_kind_key(
                conversation_id,
            ))?
            .is_some_and(|kind| kind == "channel");
        let (binding, role_at_origin, sequencer_did) =
            self.load_channel_binding_and_sequencer(conversation_id)?;
        let Some(binding) = binding else {
            return Ok(!is_channel);
        };
        match self
            .verify_workspace_join_add_admission(
                &binding,
                role_at_origin.as_deref(),
                conversation_id,
                &sequencer_did,
                requester_did,
            )
            .await
        {
            JoinAddAdmissionDecision::Admitted { .. } => Ok(true),
            JoinAddAdmissionDecision::Refused { reason } => {
                tracing::warn!(
                    conversation_id,
                    requester_did,
                    reason,
                    "refusing channel add"
                );
                Ok(false)
            }
        }
    }

    /// Mandatory §5.5 OD-1A Check (a) fulfiller guard on workspace channels:
    /// verifies live `org.atgrp.members` membership, `org.atgrp.policy` read access on
    /// `binding.channel_space_uri`, and two-way channel binding before fulfilling `joinAdd`.
    /// Fails closed on host resolution, network, or membership verification errors.
    pub(crate) async fn verify_workspace_join_add_admission(
        &self,
        binding: &WorkspaceBinding,
        metadata_role_at_origin: Option<&str>,
        conversation_id: &str,
        sequencer_did: &str,
        requester_did: &str,
    ) -> JoinAddAdmissionDecision {
        let (host_origin, host_did) = match self.load_workspace_host_hint(&binding.group_did) {
            Ok(Some(pair)) => pair,
            Ok(None) => match self.ws_resolve_group_host(&binding.group_did).await {
                Ok(resolved) => {
                    // Only a cache: failing to store it costs one more lookup.
                    let _ = self.store_workspace_host_hint(
                        &binding.group_did,
                        &resolved.host_origin,
                        &resolved.host_did,
                    );
                    (resolved.host_origin, resolved.host_did)
                }
                Err(err) => {
                    return JoinAddAdmissionDecision::Refused {
                        reason: format!("§5.5 fail-closed: unable to resolve group host: {err}"),
                    };
                }
            },
            Err(err) => {
                return JoinAddAdmissionDecision::Refused {
                    reason: format!("§5.5 fail-closed: failed to read workspace host hint: {err}"),
                };
            }
        };
        let snapshot = match self
            .ws_fetch_workspace_snapshot(
                &host_origin,
                &host_did,
                &binding.group_did,
                std::slice::from_ref(&binding.channel_space_uri),
            )
            .await
        {
            Ok(snap) => snap,
            Err(err) => {
                return JoinAddAdmissionDecision::Refused {
                    reason: format!(
                        "§5.5 fail-closed: workspace members/policy/channel snapshot unavailable: {err}"
                    ),
                };
            }
        };
        GroupRosterReconciler::new().verify_join_add_against_snapshot(
            &snapshot,
            binding,
            metadata_role_at_origin,
            conversation_id,
            sequencer_did,
            requester_did,
        )
    }

    /// Probe the account's own PDS for `org.atgrp.declaration/self` (`Catbird#570` / `Spec §9.2`).
    /// Group DIDs publish this declaration and must NEVER enroll an MLS device, so only a confirmed
    /// "no such record" answers `false`; every other failure is an error.
    pub(crate) async fn check_self_has_atgrp_declaration(&self) -> Result<bool, MLSError> {
        let pds_base = self.pds_endpoint.trim_end_matches('/');
        let url = format!(
            "{pds_base}/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey=self",
            encode_query(&self.account_did),
            encode_query(ATGRP_DECLARATION_COLLECTION),
        );
        let out = send_bounded_http(
            self.http.get(&url).header("accept", "application/json"),
            MAX_WORKSPACE_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Transport {
            message: format!("getRecord({ATGRP_DECLARATION_COLLECTION}) failed: {e}"),
            retryable: true,
            status: None,
        })?;
        let not_found = out.status == 404
            || (out.status == 400
                && serde_json::from_slice::<Value>(&out.body)
                    .is_ok_and(|body| body["error"] == "RecordNotFound"));
        if not_found {
            return Ok(false);
        }
        if !(200..300).contains(&out.status) {
            return Err(map_status_error(
                "com.atproto.repo.getRecord",
                out.status,
                &out.body,
            ));
        }
        let body: Value = serde_json::from_slice(&out.body)
            .map_err(|e| MLSError::InvalidState(format!("parse getRecord response: {e}")))?;
        let expected_uri = format!(
            "at://{}/{ATGRP_DECLARATION_COLLECTION}/self",
            self.account_did
        );
        let uri_matches = body
            .get("uri")
            .and_then(Value::as_str)
            .is_some_and(|uri| uri == expected_uri);
        let type_matches = body
            .pointer("/value/$type")
            .and_then(Value::as_str)
            .is_some_and(|t| t == ATGRP_DECLARATION_COLLECTION);
        Ok(uri_matches || type_matches)
    }

    pub(crate) fn record_expected_channel_binding(
        &self,
        conversation_id: &str,
        group_did: &str,
        channel_space_uri: &str,
        channel_rkey: &str,
        sequencer_did: &str,
    ) -> Result<(), MLSError> {
        let payload = serde_json::to_string(&json!({
            "groupDid": group_did,
            "channelSpaceUri": channel_space_uri,
            "channelRkey": channel_rkey,
            "sequencerDid": chat_wire::bare_sequencer_did(sequencer_did),
        }))?;
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &format!("expected_channel_binding:{conversation_id}"),
                &payload,
                ts,
            )
        })
    }

    async fn ws_initialize_workspace_spaces(
        &self,
        input: InitializeWorkspaceSpacesInput,
    ) -> Result<InitializedWorkspaceSpaces, MLSError> {
        let ws_uri = workspace_space_uri(&input.group_did);
        let default_ch_uri = channels_space_uri(&input.group_did, DEFAULT_CHANNELS_SKEY);
        let now = now_rfc3339_millis();

        let ws_grant = self
            .ws_get_group_auth(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
                &ws_uri,
            )
            .await?;
        let ws_policy = build_workspace_space_policy()?;
        let _ = self
            .ws_create_space_as_group(&ws_grant, WORKSPACE_SPACE_TYPE, "self", &ws_policy)
            .await?;
        let ws_write_grant = self
            .ws_get_group_auth(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
                &ws_uri,
            )
            .await?;

        let general_cat_rkey = generate_tid_rkey();
        let general_cat = CategoryRecord {
            record_type: CATEGORY_COLLECTION.to_owned(),
            name: "General".to_owned(),
            order: 100,
            collapsed_by_default: Some(false),
            created_at: now.clone(),
        };
        let _ = self
            .ws_put_space_record_as_group(
                &ws_write_grant,
                &ws_uri,
                CATEGORY_COLLECTION,
                &general_cat_rkey,
                &serde_json::to_value(&general_cat)?,
            )
            .await?;

        let config = WorkspaceConfigRecord {
            record_type: WORKSPACE_CONFIG_COLLECTION.to_owned(),
            default_sequencer_did: input.default_sequencer_did.clone(),
            archive_indexer_did: input.archive_indexer_did,
            default_channel_space: default_ch_uri.clone(),
            default_channel_id: Some(input.default_channel_conversation_id.clone()),
            default_history_visibility: Some(
                input.default_history_visibility.as_wire_str().to_owned(),
            ),
            created_at: now.clone(),
        };
        let _ = self
            .ws_put_space_record_as_group(
                &ws_write_grant,
                &ws_uri,
                WORKSPACE_CONFIG_COLLECTION,
                "self",
                &serde_json::to_value(&config)?,
            )
            .await?;

        let ch_grant = self
            .ws_get_group_auth(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
                &default_ch_uri,
            )
            .await?;
        let ch_policy =
            build_channels_space_policy(DEFAULT_CHANNELS_SKEY, false, &["member".to_owned()], &[])?;
        let _ = self
            .ws_create_space_as_group(
                &ch_grant,
                WORKSPACE_CHANNELS_SPACE_TYPE,
                DEFAULT_CHANNELS_SKEY,
                &ch_policy,
            )
            .await?;
        let ch_write_grant = self
            .ws_get_group_auth(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
                &default_ch_uri,
            )
            .await?;

        let od1c_enabled = self.is_od1c_enforcement_enabled_impl().unwrap_or(false);
        let join_access = if od1c_enabled && input.invite_link_id.is_none() {
            Some(catbird_mls::workspaces::build_channel_join_access_for_od1c(
                false,
            ))
        } else {
            input
                .invite_link_id
                .map(|invite_link_id| ChannelJoinAccessRecord::InviteLinkAccess {
                    invite_link_id,
                    invite_secret: input.invite_secret,
                    mode: input.invite_mode,
                })
        };
        let general_channel = ChannelRecord {
            record_type: CHANNEL_COLLECTION.to_owned(),
            channel_mode: "mls".to_owned(),
            conversation_id: input.default_channel_conversation_id,
            sequencer_did: input.default_sequencer_did,
            category_rkey: Some(general_cat_rkey.clone()),
            name: "general".to_owned(),
            topic: Some("General workspace chat".to_owned()),
            order: 100,
            history_visibility: ChannelHistoryVisibilityRecord::from_policy(
                input.default_history_visibility,
                rolling_days_for_policy(
                    input.default_history_visibility,
                    input.default_history_rolling_days,
                ),
            ),
            post_policy: ChannelPostPolicy::AllMembers,
            join_access,
            archived: Some(false),
            created_at: now,
        };
        let _ = self
            .ws_put_space_record_as_group(
                &ch_write_grant,
                &default_ch_uri,
                CHANNEL_COLLECTION,
                &input.default_channel_rkey,
                &serde_json::to_value(&general_channel)?,
            )
            .await?;

        Ok(InitializedWorkspaceSpaces {
            config: WorkspaceConfigDto::from(config),
            category: CategoryRecordDto {
                rkey: general_cat_rkey,
                name: general_cat.name,
                order: general_cat.order,
                collapsed_by_default: general_cat.collapsed_by_default.unwrap_or(false),
                created_at: general_cat.created_at,
            },
            channel: ChannelRecordDto::from_record(
                input.default_channel_rkey,
                default_ch_uri,
                general_channel,
                WorkspaceBindingStatus::Verified,
            ),
        })
    }

    async fn ws_fetch_workspace_snapshot(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        extra_channel_space_uris: &[String],
    ) -> Result<WorkspaceMembersSnapshot, MLSError> {
        let members_list = self
            .ws_list_members(host_origin, host_did, group_did)
            .await?;
        let members = members_list
            .into_iter()
            .map(|m| {
                let did = m.actor.did.as_str().to_owned();
                let roles = m.roles.into_iter().map(|r| r.role).collect();
                (did, roles)
            })
            .collect();
        let role_definitions = self
            .ws_fetch_group_role_definitions(host_origin, host_did, group_did)
            .await?;

        let mut space_uris = BTreeSet::new();
        let mut preloaded_policies = BTreeMap::new();
        for sp in self
            .ws_list_channel_spaces(host_origin, host_did, group_did)
            .await?
        {
            let uri = sp.uri.as_str().to_owned();
            space_uris.insert(uri.clone());
            if let Some(pol) = sp.policy {
                preloaded_policies.insert(uri, *pol);
            }
        }
        for extra in extra_channel_space_uris {
            space_uris.insert(extra.clone());
        }

        let mut channel_spaces = Vec::with_capacity(space_uris.len());
        for space_uri in space_uris {
            let policy = match preloaded_policies.remove(&space_uri) {
                Some(p) => p,
                None => {
                    self.ws_fetch_space_policy(host_origin, host_did, group_did, &space_uri)
                        .await?
                }
            };
            let channels = self
                .ws_read_channels_in_space(host_origin, host_did, group_did, &space_uri)
                .await?;
            channel_spaces.push(WorkspaceChannelSpaceSnapshot {
                space_uri,
                policy,
                channels,
            });
        }

        Ok(WorkspaceMembersSnapshot {
            group_did: group_did.to_owned(),
            members,
            role_definitions,
            channel_spaces,
        })
    }

    async fn ws_discover_joined_groups_partitioned(
        &self,
    ) -> Result<WorkspaceDiscoveryResult, MLSError> {
        let local_channel_bindings = self.collect_local_channel_bindings();
        let group_dids = self.ws_discover_joined_group_dids().await?;
        let mut workspaces = Vec::new();
        let mut without_channels = Vec::new();

        for group_did in group_dids {
            let Ok(resolved) = self.ws_resolve_group_host(&group_did).await else {
                continue;
            };
            let Ok(group_resp) = self
                .ws_get_group(&resolved.host_origin, &resolved.host_did, &group_did)
                .await
            else {
                continue;
            };
            let viewer_roles: Vec<String> = group_resp
                .group
                .viewer
                .as_ref()
                .map(|v| v.roles.iter().map(|r| r.role.clone()).collect())
                .unwrap_or_default();
            let role_defs = self
                .ws_fetch_group_role_definitions(
                    &resolved.host_origin,
                    &resolved.host_did,
                    &group_did,
                )
                .await
                .unwrap_or_default();
            let viewer_mls_role = map_atgrp_roles_to_mls_role(&viewer_roles, &role_defs);
            let display_name = group_resp
                .group
                .display_name
                .clone()
                .unwrap_or_else(|| group_resp.group.handle.as_str().to_owned());
            let member_count = group_resp.group.member_count.unwrap_or(0).max(0) as u64;

            let maybe_config = self
                .ws_read_workspace_config(&resolved.host_origin, &resolved.host_did, &group_did)
                .await
                .ok()
                .flatten();

            if let Some(config) = maybe_config {
                let categories = self
                    .ws_read_categories(&resolved.host_origin, &resolved.host_did, &group_did)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(rkey, c)| CategoryRecordDto {
                        rkey,
                        name: c.name,
                        order: c.order,
                        collapsed_by_default: c.collapsed_by_default.unwrap_or(false),
                        created_at: c.created_at,
                    })
                    .collect();

                let mut channel_spaces: BTreeSet<String> = BTreeSet::new();
                channel_spaces.insert(config.default_channel_space.clone());
                for sp in group_resp.spaces.unwrap_or_default() {
                    if sp.space_type.as_str() == WORKSPACE_CHANNELS_SPACE_TYPE {
                        channel_spaces.insert(sp.uri.as_str().to_owned());
                    }
                }

                let mut channels = Vec::new();
                for space_uri in channel_spaces {
                    let Ok(recs) = self
                        .ws_read_channels_in_space(
                            &resolved.host_origin,
                            &resolved.host_did,
                            &group_did,
                            &space_uri,
                        )
                        .await
                    else {
                        continue;
                    };
                    for (rkey, rec) in recs {
                        let status = match local_channel_bindings.get(&rec.conversation_id) {
                            Some(local) => verify_two_way_workspace_binding(
                                &rec.conversation_id,
                                &local.sequencer_did,
                                local.workspace_binding.as_ref(),
                                local.role_at_origin.as_deref(),
                                WorkspaceSpaceRecordObservation::Found {
                                    group_did: &group_did,
                                    channel_space_uri: &space_uri,
                                    channel_rkey: &rkey,
                                    record_conversation_id: &rec.conversation_id,
                                    record_sequencer_did: &rec.sequencer_did,
                                },
                            ),
                            None => WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                                reason: "channel not yet joined locally; two-way binding will be verified upon join".into(),
                            },
                        };
                        channels.push(ChannelRecordDto::from_record(
                            rkey,
                            space_uri.clone(),
                            rec,
                            status,
                        ));
                    }
                }
                channels.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.name.cmp(&b.name)));

                workspaces.push(WorkspaceSummary {
                    group_did: group_did.clone(),
                    handle: group_resp.group.handle.as_str().to_owned(),
                    display_name,
                    description: group_resp.group.description,
                    host_origin: resolved.host_origin,
                    host_did: resolved.host_did,
                    member_count,
                    viewer_roles,
                    viewer_mls_role,
                    config: WorkspaceConfigDto::from(config),
                    categories,
                    channels,
                });
            } else {
                without_channels.push(JoinedGroupWithoutChannels {
                    group_did,
                    handle: group_resp.group.handle.as_str().to_owned(),
                    display_name,
                    description: group_resp.group.description,
                    host_origin: resolved.host_origin,
                    host_did: resolved.host_did,
                    member_count,
                    viewer_is_admin: viewer_mls_role == MemberRole::Admin,
                    viewer_roles,
                });
            }
        }

        Ok(WorkspaceDiscoveryResult {
            workspaces,
            without_channels,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn ws_rotate_channel_link_and_space_record(
        &self,
        host_origin: &str,
        host_did: &str,
        group_did: &str,
        channel_space_uri: &str,
        channel_rkey: &str,
        conversation_id: &str,
    ) -> Result<(String, bool), MLSError> {
        let existing = self
            .ws_read_channels_in_space(host_origin, host_did, group_did, channel_space_uri)
            .await?
            .into_iter()
            .find(|(rk, _)| rk == channel_rkey)
            .map(|(_, rec)| rec)
            .ok_or_else(|| {
                MLSError::InvalidState(format!(
                    "channel `{channel_rkey}` missing from `{channel_space_uri}`"
                ))
            })?;

        let od1c_channel = self.is_od1c_enforcement_enabled_impl().unwrap_or(false)
            || self
                .is_channel_od1c_enabled_impl(conversation_id)
                .unwrap_or(false);
        if od1c_channel {
            let mut updated = existing;
            let changed = catbird_mls::workspaces::strip_static_invite_secret_from_channel_record(
                &mut updated,
                true,
            );
            if changed {
                let grant = self
                    .ws_get_group_auth(host_origin, host_did, group_did, channel_space_uri)
                    .await?;
                let _ = self
                    .ws_put_space_record_as_group(
                        &grant,
                        channel_space_uri,
                        CHANNEL_COLLECTION,
                        channel_rkey,
                        &json!(updated),
                    )
                    .await?;
            }
            return Ok((String::new(), changed));
        }

        let (replace_id, mode_dto, mode_str) = match existing.join_access.as_ref() {
            Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id,
                mode,
                ..
            }) => {
                let m_str = mode.as_deref().unwrap_or("open").to_owned();
                let m_dto = if m_str == "approvalRequired" {
                    InviteLinkModeDto::ApprovalRequired
                } else {
                    InviteLinkModeDto::Open
                };
                (Some(invite_link_id.clone()), m_dto, m_str)
            }
            _ => (None, InviteLinkModeDto::Open, "open".to_owned()),
        };

        let (new_link, new_secret_b64) = self
            .create_channel_invite_link_raw_impl(
                conversation_id,
                mode_dto,
                replace_id,
                Some(existing.name.clone()),
                existing.topic.clone(),
            )
            .await?;

        let mut updated = existing;
        updated.join_access = Some(ChannelJoinAccessRecord::InviteLinkAccess {
            invite_link_id: new_link.invite_link_id.clone(),
            invite_secret: Some(new_secret_b64),
            mode: Some(mode_str),
        });

        let grant = self
            .ws_get_group_auth(host_origin, host_did, group_did, channel_space_uri)
            .await?;
        let _ = self
            .ws_put_space_record_as_group(
                &grant,
                channel_space_uri,
                CHANNEL_COLLECTION,
                channel_rkey,
                &json!(updated),
            )
            .await?;
        Ok((new_link.invite_link_id, true))
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// `#[wasm_bindgen]` Workspace & Channel Methods on `WasmMlsClient`
// ═══════════════════════════════════════════════════════════════════════════

#[wasm_bindgen]
impl WasmMlsClient {
    /// Open `WasmMlsClient` with explicit OAuth `Session.member` context (`Spec §9.2`).
    #[wasm_bindgen(js_name = openForSessionAsync)]
    pub async fn open_for_session_async(
        account_did: String,
        device_id: String,
        home_ds_did: String,
        home_ds_endpoint: String,
        pds_endpoint: String,
        db_key_hex: String,
        approving_member_did: Option<String>,
    ) -> Result<WasmMlsClient, JsValue> {
        let client = Self::open_async(
            account_did,
            device_id,
            home_ds_did,
            home_ds_endpoint,
            pds_endpoint,
            db_key_hex,
        )
        .await?;
        client
            .set_session_member_did_impl(approving_member_did)
            .map_err(mls_to_js_err)?;
        Ok(client)
    }

    #[wasm_bindgen(js_name = setSessionMemberDid)]
    pub fn set_session_member_did(
        &self,
        approving_member_did: Option<String>,
    ) -> Result<(), JsValue> {
        self.set_session_member_did_impl(approving_member_did)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = approvingMemberDid)]
    pub fn approving_member_did(&self) -> Option<String> {
        self.session_member_did.borrow().clone()
    }

    #[wasm_bindgen(js_name = isGroupSession)]
    pub fn is_group_session(&self) -> bool {
        self.session_member_did.borrow().is_some()
    }

    #[wasm_bindgen(js_name = sessionMlsRouting)]
    pub fn session_mls_routing(&self) -> Result<JsValue, JsValue> {
        let routing: MlsSessionRouting = resolve_mls_actor_identity(&SessionIdentityContext {
            session_did: self.account_did.clone(),
            approving_member_did: self.session_member_did.borrow().clone(),
        })
        .map_err(mls_to_js_err)?;
        to_js_val(&routing)
    }

    #[wasm_bindgen(js_name = setLocalBlockedDids)]
    pub fn set_local_blocked_dids(&self, blocked_dids_js: JsValue) -> Result<(), JsValue> {
        let blocked_dids: Vec<String> = serde_wasm_bindgen::from_value(blocked_dids_js)
            .map_err(|e| JsValue::from_str(&format!("invalid blockedDids array: {e}")))?;
        let mut normalized = BTreeSet::new();
        for raw in blocked_dids {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            normalized.insert(normalize_account_did(trimmed).map_err(mls_to_js_err)?);
        }
        let payload = serde_json::to_string(&normalized.into_iter().collect::<Vec<_>>())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let ts = now_ms();
        self.require_db_mls()
            .map_err(mls_to_js_err)?
            .write_tx(|tx| tx.put_account_meta(LOCAL_BLOCKED_DIDS_META_KEY, &payload, ts))
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = listLocalBlockedDids)]
    pub fn list_local_blocked_dids(&self) -> Result<JsValue, JsValue> {
        let backend = self.require_db_mls().map_err(mls_to_js_err)?.backend();
        let dids: Vec<String> = match backend
            .get_account_meta(LOCAL_BLOCKED_DIDS_META_KEY)
            .map_err(mls_to_js_err)?
        {
            Some(raw) => serde_json::from_str(&raw)
                .map_err(|e| JsValue::from_str(&format!("decode local blocked DIDs: {e}")))?,
            None => Vec::new(),
        };
        to_js_val(&dids)
    }

    #[wasm_bindgen(js_name = isSenderLocallyBlockedInChannel)]
    pub fn is_sender_locally_blocked_in_channel(
        &self,
        conversation_id: String,
        sender_did: String,
    ) -> Result<bool, JsValue> {
        let norm_sender = normalize_account_did(&sender_did).map_err(mls_to_js_err)?;
        let backend = self.require_db_mls().map_err(mls_to_js_err)?.backend();
        let is_channel = backend
            .get_account_meta(&crate::security_policy::conversation_kind_key(
                &conversation_id,
            ))
            .map_err(mls_to_js_err)?
            .is_some_and(|k| k == "channel");
        if !is_channel {
            return Ok(false);
        }
        let Some(raw) = backend
            .get_account_meta(LOCAL_BLOCKED_DIDS_META_KEY)
            .map_err(mls_to_js_err)?
        else {
            return Ok(false);
        };
        let blocked: Vec<String> = serde_json::from_str(&raw).unwrap_or_default();
        Ok(blocked.iter().any(|d| d == &norm_sender))
    }

    #[wasm_bindgen(js_name = listChannelMessagesWithBlockFlags)]
    pub fn list_channel_messages_with_block_flags(
        &self,
        conversation_id: String,
        before_seq: Option<i64>,
        limit: u32,
    ) -> Result<JsValue, JsValue> {
        let backend = self.require_db_mls().map_err(mls_to_js_err)?.backend();
        let is_channel = backend
            .get_account_meta(&crate::security_policy::conversation_kind_key(
                &conversation_id,
            ))
            .map_err(mls_to_js_err)?
            .is_some_and(|k| k == "channel");
        let blocked_set: BTreeSet<String> = if is_channel {
            backend
                .get_account_meta(LOCAL_BLOCKED_DIDS_META_KEY)
                .map_err(mls_to_js_err)?
                .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
                .unwrap_or_default()
                .into_iter()
                .collect()
        } else {
            BTreeSet::new()
        };
        let messages = backend
            .list_messages(&conversation_id, before_seq, limit as usize)
            .map_err(mls_to_js_err)?;
        let rows: Vec<WasmChannelMessageRow> = messages
            .into_iter()
            .map(|message| {
                let collapsed_by_local_block =
                    is_channel && blocked_set.contains(&message.sender_did);
                WasmChannelMessageRow {
                    message,
                    collapsed_by_local_block,
                }
            })
            .collect();
        to_js_val(&rows)
    }

    #[wasm_bindgen(js_name = listPostPolicyRejections)]
    pub fn list_post_policy_rejections(&self, conversation_id: String) -> Result<JsValue, JsValue> {
        let backend = self.require_db_mls().map_err(mls_to_js_err)?.backend();
        let key = channel_post_policy_rejections_key(&conversation_id);
        let rows: Vec<PostPolicyRejectionRecord> =
            match backend.get_account_meta(&key).map_err(mls_to_js_err)? {
                Some(raw) => serde_json::from_str(&raw).map_err(|e| {
                    JsValue::from_str(&format!("decode channel postPolicy rejections: {e}"))
                })?,
                None => Vec::new(),
            };
        to_js_val(&rows)
    }

    #[wasm_bindgen(js_name = cacheWorkspaceHostHint)]
    pub fn cache_workspace_host_hint(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
    ) -> Result<(), JsValue> {
        self.store_workspace_host_hint(&group_did, &host_origin, &host_did)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = createChannelConversation)]
    pub async fn create_channel_conversation(
        &self,
        conversation_id: String,
        sequencer_did: String,
        member_dids_js: JsValue,
        title: Option<String>,
        description: Option<String>,
        workspace_binding_js: JsValue,
    ) -> Result<JsValue, JsValue> {
        let member_dids: Vec<String> = serde_wasm_bindgen::from_value(member_dids_js)
            .map_err(|e| JsValue::from_str(&format!("invalid memberDids: {e}")))?;
        let workspace_binding: WorkspaceBinding =
            serde_wasm_bindgen::from_value(workspace_binding_js)
                .map_err(|e| JsValue::from_str(&format!("invalid WorkspaceBinding: {e}")))?;
        let row = self
            .create_channel_conversation_impl(
                conversation_id,
                sequencer_did,
                member_dids,
                title,
                description,
                workspace_binding,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = updateChannelWorkspaceBinding)]
    pub async fn update_channel_workspace_binding(
        &self,
        conversation_id: String,
        binding_js: JsValue,
    ) -> Result<JsValue, JsValue> {
        let binding: WorkspaceBinding = serde_wasm_bindgen::from_value(binding_js)
            .map_err(|e| JsValue::from_str(&format!("invalid WorkspaceBinding: {e}")))?;
        let row = self
            .update_channel_workspace_binding_impl(&conversation_id, binding)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&row)
    }

    #[wasm_bindgen(js_name = changeParticipantRole)]
    pub async fn change_participant_role(
        &self,
        conversation_id: String,
        target_did: String,
        role: String,
    ) -> Result<(), JsValue> {
        let parsed_role = MemberRole::from_wire_str(role.trim()).map_err(mls_to_js_err)?;
        self.require_personal_session_for_mls_ops()
            .map_err(mls_to_js_err)?;
        self.change_participant_role_impl(&conversation_id, &target_did, parsed_role.as_wire_str())
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = discoverJoinedGroupsPartitioned)]
    pub async fn discover_joined_groups_partitioned(&self) -> Result<JsValue, JsValue> {
        let res = self
            .ws_discover_joined_groups_partitioned()
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&res)
    }

    #[wasm_bindgen(js_name = listWorkspaces)]
    pub async fn list_workspaces(&self) -> Result<JsValue, JsValue> {
        let res = self
            .ws_discover_joined_groups_partitioned()
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&res.workspaces)
    }

    #[wasm_bindgen(js_name = listJoinedGroupsWithoutChannels)]
    pub async fn list_joined_groups_without_channels(&self) -> Result<JsValue, JsValue> {
        let res = self
            .ws_discover_joined_groups_partitioned()
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&res.without_channels)
    }

    #[wasm_bindgen(js_name = initializeWorkspaceSpaces)]
    pub async fn initialize_workspace_spaces(&self, input_js: JsValue) -> Result<JsValue, JsValue> {
        let input: InitializeWorkspaceSpacesInput = serde_wasm_bindgen::from_value(input_js)
            .map_err(|e| {
                JsValue::from_str(&format!("invalid InitializeWorkspaceSpacesInput: {e}"))
            })?;
        let out = self
            .ws_initialize_workspace_spaces(input)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&out)
    }

    #[wasm_bindgen(js_name = createWorkspace)]
    pub async fn create_workspace(&self, input_js: JsValue) -> Result<JsValue, JsValue> {
        let input: CreateWorkspaceInput = serde_wasm_bindgen::from_value(input_js)
            .map_err(|e| JsValue::from_str(&format!("invalid CreateWorkspaceInput: {e}")))?;
        self.require_personal_session_for_mls_ops()
            .map_err(mls_to_js_err)?;

        let created_did = self
            .ws_create_group(&input.host_origin, &input.host_did, &input)
            .await
            .map_err(mls_to_js_err)?;

        let history_policy = input
            .default_history_visibility
            .unwrap_or(ChannelHistoryPolicy::Shared);
        let history_rolling_days =
            rolling_days_for_policy(history_policy, input.default_history_rolling_days);
        let default_ch_space = channels_space_uri(&created_did, DEFAULT_CHANNELS_SKEY);
        let general_rkey = generate_tid_rkey();
        let general_convo_id = uuid::Uuid::new_v4().hyphenated().to_string();

        let binding = WorkspaceBinding {
            group_did: created_did.clone(),
            channel_space_uri: default_ch_space,
            channel_rkey: general_rkey.clone(),
            channel_mode: "mls".to_owned(),
            history_policy,
            history_rolling_days,
            post_policy: ChannelPostPolicy::AllMembers,
            predecessor_conversation_id: None,
        };
        let od1c_enabled = self
            .is_od1c_enforcement_enabled_impl()
            .map_err(mls_to_js_err)?;
        let init_out = if od1c_enabled {
            // Wave 4 OD-1C: Create `workspace/self` + `channels/default` (`publicRead: false`)
            // BEFORE `createConversation` so `mls-ds`'s pre-tx probe sees the live private Space,
            // and NEVER populate static `inviteSecret`.
            let spaces_out = self
                .ws_initialize_workspace_spaces(InitializeWorkspaceSpacesInput {
                    host_origin: input.host_origin.clone(),
                    host_did: input.host_did.clone(),
                    group_did: created_did.clone(),
                    default_sequencer_did: input.default_sequencer_did.clone(),
                    archive_indexer_did: input.archive_indexer_did,
                    default_history_visibility: history_policy,
                    default_history_rolling_days: history_rolling_days,
                    default_channel_rkey: general_rkey,
                    default_channel_conversation_id: general_convo_id.clone(),
                    invite_link_id: None,
                    invite_secret: None,
                    invite_mode: None,
                })
                .await
                .map_err(mls_to_js_err)?;
            let _ = self
                .create_channel_conversation_impl(
                    general_convo_id,
                    input.default_sequencer_did,
                    Vec::new(),
                    Some("general".to_owned()),
                    Some("General workspace chat".to_owned()),
                    binding,
                )
                .await
                .map_err(mls_to_js_err)?;
            spaces_out
        } else {
            let _ = self
                .create_channel_conversation_impl(
                    general_convo_id.clone(),
                    input.default_sequencer_did.clone(),
                    Vec::new(),
                    Some("general".to_owned()),
                    Some("General workspace chat".to_owned()),
                    binding,
                )
                .await
                .map_err(mls_to_js_err)?;
            let (link_info, raw_secret_b64) = self
                .create_channel_invite_link_raw_impl(
                    &general_convo_id,
                    InviteLinkModeDto::Open,
                    None,
                    Some("general".to_owned()),
                    Some("General workspace chat".to_owned()),
                )
                .await
                .map_err(mls_to_js_err)?;

            self.ws_initialize_workspace_spaces(InitializeWorkspaceSpacesInput {
                host_origin: input.host_origin.clone(),
                host_did: input.host_did.clone(),
                group_did: created_did.clone(),
                default_sequencer_did: input.default_sequencer_did,
                archive_indexer_did: input.archive_indexer_did,
                default_history_visibility: history_policy,
                default_history_rolling_days: history_rolling_days,
                default_channel_rkey: general_rkey,
                default_channel_conversation_id: general_convo_id,
                invite_link_id: Some(link_info.invite_link_id),
                invite_secret: Some(raw_secret_b64),
                invite_mode: Some("open".to_owned()),
            })
            .await
            .map_err(mls_to_js_err)?
        };

        let summary = WorkspaceSummary {
            group_did: created_did,
            handle: input.handle,
            display_name: input.display_name,
            description: input.description,
            host_origin: input.host_origin,
            host_did: input.host_did,
            member_count: 1 + input.stewards.len() as u64,
            viewer_roles: vec!["member".to_owned(), "admin".to_owned()],
            viewer_mls_role: MemberRole::Admin,
            config: init_out.config,
            categories: vec![init_out.category],
            channels: vec![init_out.channel],
        };
        to_js_val(&summary)
    }

    #[wasm_bindgen(js_name = enableChannelsForGroup)]
    pub async fn enable_channels_for_group(&self, input_js: JsValue) -> Result<JsValue, JsValue> {
        let input: EnableChannelsInput = serde_wasm_bindgen::from_value(input_js)
            .map_err(|e| JsValue::from_str(&format!("invalid EnableChannelsInput: {e}")))?;
        self.require_personal_session_for_mls_ops()
            .map_err(mls_to_js_err)?;

        let group_resp = self
            .ws_get_group(&input.host_origin, &input.host_did, &input.group_did)
            .await
            .map_err(mls_to_js_err)?;
        let viewer_roles: Vec<String> = group_resp
            .group
            .viewer
            .as_ref()
            .map(|v| v.roles.iter().map(|r| r.role.clone()).collect())
            .unwrap_or_default();
        let role_defs = self
            .ws_fetch_group_role_definitions(&input.host_origin, &input.host_did, &input.group_did)
            .await
            .unwrap_or_default();
        let viewer_mls_role = map_atgrp_roles_to_mls_role(&viewer_roles, &role_defs);
        if viewer_mls_role != MemberRole::Admin {
            return Err(mls_to_js_err(MLSError::insufficient_permissions(
                "only a workspace admin may enable channels on an Atmosphere Group",
            )));
        }

        let history_policy = input
            .default_history_visibility
            .unwrap_or(ChannelHistoryPolicy::Shared);
        let history_rolling_days =
            rolling_days_for_policy(history_policy, input.default_history_rolling_days);
        let default_ch_space = channels_space_uri(&input.group_did, DEFAULT_CHANNELS_SKEY);
        let general_rkey = generate_tid_rkey();
        let general_convo_id = uuid::Uuid::new_v4().hyphenated().to_string();

        let binding = WorkspaceBinding {
            group_did: input.group_did.clone(),
            channel_space_uri: default_ch_space,
            channel_rkey: general_rkey.clone(),
            channel_mode: "mls".to_owned(),
            history_policy,
            history_rolling_days,
            post_policy: ChannelPostPolicy::AllMembers,
            predecessor_conversation_id: None,
        };
        let od1c_enabled = self
            .is_od1c_enforcement_enabled_impl()
            .map_err(mls_to_js_err)?;
        let init_out = if od1c_enabled {
            let spaces_out = self
                .ws_initialize_workspace_spaces(InitializeWorkspaceSpacesInput {
                    host_origin: input.host_origin.clone(),
                    host_did: input.host_did.clone(),
                    group_did: input.group_did.clone(),
                    default_sequencer_did: input.default_sequencer_did.clone(),
                    archive_indexer_did: input.archive_indexer_did,
                    default_history_visibility: history_policy,
                    default_history_rolling_days: history_rolling_days,
                    default_channel_rkey: general_rkey,
                    default_channel_conversation_id: general_convo_id.clone(),
                    invite_link_id: None,
                    invite_secret: None,
                    invite_mode: None,
                })
                .await
                .map_err(mls_to_js_err)?;
            let _ = self
                .create_channel_conversation_impl(
                    general_convo_id,
                    input.default_sequencer_did,
                    Vec::new(),
                    Some("general".to_owned()),
                    Some("General workspace chat".to_owned()),
                    binding,
                )
                .await
                .map_err(mls_to_js_err)?;
            spaces_out
        } else {
            let _ = self
                .create_channel_conversation_impl(
                    general_convo_id.clone(),
                    input.default_sequencer_did.clone(),
                    Vec::new(),
                    Some("general".to_owned()),
                    Some("General workspace chat".to_owned()),
                    binding,
                )
                .await
                .map_err(mls_to_js_err)?;
            let (link_info, raw_secret_b64) = self
                .create_channel_invite_link_raw_impl(
                    &general_convo_id,
                    InviteLinkModeDto::Open,
                    None,
                    Some("general".to_owned()),
                    Some("General workspace chat".to_owned()),
                )
                .await
                .map_err(mls_to_js_err)?;

            self.ws_initialize_workspace_spaces(InitializeWorkspaceSpacesInput {
                host_origin: input.host_origin.clone(),
                host_did: input.host_did.clone(),
                group_did: input.group_did.clone(),
                default_sequencer_did: input.default_sequencer_did,
                archive_indexer_did: input.archive_indexer_did,
                default_history_visibility: history_policy,
                default_history_rolling_days: history_rolling_days,
                default_channel_rkey: general_rkey,
                default_channel_conversation_id: general_convo_id,
                invite_link_id: Some(link_info.invite_link_id),
                invite_secret: Some(raw_secret_b64),
                invite_mode: Some("open".to_owned()),
            })
            .await
            .map_err(mls_to_js_err)?
        };

        let summary = WorkspaceSummary {
            group_did: input.group_did,
            handle: group_resp.group.handle.as_str().to_owned(),
            display_name: group_resp
                .group
                .display_name
                .unwrap_or_else(|| group_resp.group.handle.as_str().to_owned()),
            description: group_resp.group.description,
            host_origin: input.host_origin,
            host_did: input.host_did,
            member_count: group_resp.group.member_count.unwrap_or(1).max(1) as u64,
            viewer_roles,
            viewer_mls_role,
            config: init_out.config,
            categories: vec![init_out.category],
            channels: vec![init_out.channel],
        };
        to_js_val(&summary)
    }

    #[wasm_bindgen(js_name = createCategory)]
    pub async fn create_category(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
        name: String,
        order: i64,
        collapsed_by_default: bool,
    ) -> Result<JsValue, JsValue> {
        if name.trim().is_empty() {
            return Err(mls_to_js_err(MLSError::invalid_input(
                "category name must not be empty",
            )));
        }
        let ws_uri = workspace_space_uri(&group_did);
        let grant = self
            .ws_get_group_auth(&host_origin, &host_did, &group_did, &ws_uri)
            .await
            .map_err(mls_to_js_err)?;
        let rkey = generate_tid_rkey();
        let created_at = now_rfc3339_millis();
        let rec = CategoryRecord {
            record_type: CATEGORY_COLLECTION.to_owned(),
            name: name.clone(),
            order,
            collapsed_by_default: Some(collapsed_by_default),
            created_at: created_at.clone(),
        };
        let _ = self
            .ws_put_space_record_as_group(
                &grant,
                &ws_uri,
                CATEGORY_COLLECTION,
                &rkey,
                &serde_json::to_value(&rec).map_err(|e| JsValue::from_str(&e.to_string()))?,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&CategoryRecordDto {
            rkey,
            name,
            order,
            collapsed_by_default,
            created_at,
        })
    }

    #[wasm_bindgen(js_name = createChannel)]
    pub async fn create_channel(&self, input_js: JsValue) -> Result<JsValue, JsValue> {
        let input: CreateChannelInput = serde_wasm_bindgen::from_value(input_js)
            .map_err(|e| JsValue::from_str(&format!("invalid CreateChannelInput: {e}")))?;
        self.require_personal_session_for_mls_ops()
            .map_err(mls_to_js_err)?;
        if input.name.trim().is_empty() {
            return Err(mls_to_js_err(MLSError::invalid_input(
                "channel name must not be empty",
            )));
        }

        let is_private_tier = input.unlisted || !input.allowed_roles.is_empty();
        let target_space_uri = match input.channel_space_uri {
            Some(uri) => uri,
            None if !is_private_tier => channels_space_uri(&input.group_did, DEFAULT_CHANNELS_SKEY),
            None => {
                let tier_skey = generate_tid_rkey();
                let uri = channels_space_uri(&input.group_did, &tier_skey);
                let grant = self
                    .ws_get_group_auth(&input.host_origin, &input.host_did, &input.group_did, &uri)
                    .await
                    .map_err(mls_to_js_err)?;
                let policy =
                    build_channels_space_policy(&tier_skey, true, &input.allowed_roles, &[])
                        .map_err(mls_to_js_err)?;
                let _ = self
                    .ws_create_space_as_group(
                        &grant,
                        WORKSPACE_CHANNELS_SPACE_TYPE,
                        &tier_skey,
                        &policy,
                    )
                    .await
                    .map_err(mls_to_js_err)?;
                uri
            }
        };

        let rkey = generate_tid_rkey();
        let conversation_id = uuid::Uuid::new_v4().hyphenated().to_string();
        let binding = WorkspaceBinding {
            group_did: input.group_did.clone(),
            channel_space_uri: target_space_uri.clone(),
            channel_rkey: rkey.clone(),
            channel_mode: "mls".to_owned(),
            history_policy: input.history_policy,
            history_rolling_days: rolling_days_for_policy(input.history_policy, input.rolling_days),
            post_policy: input.post_policy,
            predecessor_conversation_id: None,
        };
        let _ = self
            .create_channel_conversation_impl(
                conversation_id.clone(),
                input.sequencer_did.clone(),
                Vec::new(),
                Some(input.name.clone()),
                input.topic.clone(),
                binding,
            )
            .await
            .map_err(mls_to_js_err)?;

        let vis_dto = catbird_mls::client::ChannelHistoryVisibilityDto::from_history_policy(
            input.history_policy,
            input.rolling_days,
        );
        let _ = self.set_channel_history_visibility_impl(&conversation_id, vis_dto);
        if let Ok(Some(ws_cfg)) = self
            .ws_read_workspace_config(&input.host_origin, &input.host_did, &input.group_did)
            .await
        {
            if ws_cfg.archive_indexer_did.is_some() {
                let _ = self.set_channel_archive_indexer_config_impl(
                    &conversation_id,
                    ws_cfg.archive_indexer_did,
                    None,
                );
            }
        }

        let approval_required = input.approval_required.unwrap_or(is_private_tier);
        let od1c_enabled = self
            .is_od1c_enforcement_enabled_impl()
            .map_err(mls_to_js_err)?;
        let join_access = if od1c_enabled {
            Some(catbird_mls::workspaces::build_channel_join_access_for_od1c(
                approval_required,
            ))
        } else {
            let link_mode = if approval_required {
                InviteLinkModeDto::ApprovalRequired
            } else {
                InviteLinkModeDto::Open
            };
            let (link_info, raw_secret_b64) = self
                .create_channel_invite_link_raw_impl(
                    &conversation_id,
                    link_mode,
                    None,
                    Some(input.name.clone()),
                    input.topic.clone(),
                )
                .await
                .map_err(mls_to_js_err)?;
            Some(ChannelJoinAccessRecord::InviteLinkAccess {
                invite_link_id: link_info.invite_link_id,
                invite_secret: Some(raw_secret_b64),
                mode: Some(if approval_required {
                    "approvalRequired".to_owned()
                } else {
                    "open".to_owned()
                }),
            })
        };

        let created_at = now_rfc3339_millis();
        let rec = ChannelRecord {
            record_type: CHANNEL_COLLECTION.to_owned(),
            channel_mode: "mls".to_owned(),
            conversation_id,
            sequencer_did: input.sequencer_did,
            category_rkey: input.category_rkey,
            name: input.name,
            topic: input.topic,
            order: input.order,
            history_visibility: ChannelHistoryVisibilityRecord::from_policy(
                input.history_policy,
                input.rolling_days,
            ),
            post_policy: input.post_policy,
            join_access,
            archived: Some(false),
            created_at,
        };

        let grant = self
            .ws_get_group_auth(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
                &target_space_uri,
            )
            .await
            .map_err(mls_to_js_err)?;
        let _ = self
            .ws_put_space_record_as_group(
                &grant,
                &target_space_uri,
                CHANNEL_COLLECTION,
                &rkey,
                &serde_json::to_value(&rec).map_err(|e| JsValue::from_str(&e.to_string()))?,
            )
            .await
            .map_err(mls_to_js_err)?;

        to_js_val(&ChannelRecordDto::from_record(
            rkey,
            target_space_uri,
            rec,
            WorkspaceBindingStatus::Verified,
        ))
    }

    #[wasm_bindgen(js_name = joinChannel)]
    pub async fn join_channel(&self, input_js: JsValue) -> Result<JsValue, JsValue> {
        let input: JoinChannelInput = serde_wasm_bindgen::from_value(input_js)
            .map_err(|e| JsValue::from_str(&format!("invalid JoinChannelInput: {e}")))?;
        if input.invite_link_id.trim().is_empty() && input.invite_secret.trim().is_empty() {
            let approval_required = self
                .ws_read_channels_in_space(
                    &input.host_origin,
                    &input.host_did,
                    &input.group_did,
                    &input.channel_space_uri,
                )
                .await
                .ok()
                .and_then(|recs| {
                    recs.into_iter()
                        .find(|(rk, _)| rk == &input.channel_rkey)
                        .and_then(|(_, rec)| match rec.join_access {
                            Some(ChannelJoinAccessRecord::DelegationAccess {
                                approval_required,
                            }) => approval_required,
                            Some(ChannelJoinAccessRecord::InviteLinkAccess { mode, .. }) => {
                                Some(mode.as_deref() == Some("approvalRequired"))
                            }
                            None => None,
                        })
                })
                .unwrap_or(false);
            let res = self
                .join_channel_with_delegation_impl(catbird_mls::workspaces::JoinChannelOd1cInput {
                    group_did: input.group_did,
                    host_origin: input.host_origin,
                    host_did: input.host_did,
                    channel_space_uri: input.channel_space_uri,
                    channel_rkey: input.channel_rkey,
                    conversation_id: input.conversation_id,
                    sequencer_did: input.sequencer_did,
                    approval_required,
                })
                .await
                .map_err(mls_to_js_err)?;
            return to_js_val(&res);
        }
        self.require_personal_session_for_mls_ops()
            .map_err(mls_to_js_err)?;
        self.record_expected_channel_binding(
            &input.conversation_id,
            &input.group_did,
            &input.channel_space_uri,
            &input.channel_rkey,
            &input.sequencer_did,
        )
        .map_err(mls_to_js_err)?;
        let res: RedeemInviteLinkResult = self
            .redeem_channel_invite_secret_with_space_impl(
                &input.invite_link_id,
                &input.invite_secret,
                &input.sequencer_did,
                Some((&input.group_did, &input.channel_space_uri)),
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&res)
    }

    #[wasm_bindgen(js_name = updateChannelCategory)]
    pub async fn update_channel_category(&self, input_js: JsValue) -> Result<JsValue, JsValue> {
        let input: UpdateChannelCategoryInput = serde_wasm_bindgen::from_value(input_js)
            .map_err(|e| JsValue::from_str(&format!("invalid UpdateChannelCategoryInput: {e}")))?;
        let existing = self
            .ws_read_channels_in_space(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
                &input.channel_space_uri,
            )
            .await
            .map_err(mls_to_js_err)?
            .into_iter()
            .find(|(rk, _)| rk == &input.channel_rkey)
            .map(|(_, rec)| rec)
            .ok_or_else(|| {
                mls_to_js_err(MLSError::InvalidState(format!(
                    "channel `{}` not found in `{}`",
                    input.channel_rkey, input.channel_space_uri
                )))
            })?;

        let mut updated = existing;
        updated.category_rkey = input.category_rkey;
        if let Some(order) = input.order {
            updated.order = order;
        }
        let strip_od1c = self.is_od1c_enforcement_enabled_impl().unwrap_or(false)
            || self
                .is_channel_od1c_enabled_impl(&updated.conversation_id)
                .unwrap_or(false);
        let _ = catbird_mls::workspaces::strip_static_invite_secret_from_channel_record(
            &mut updated,
            strip_od1c,
        );
        let grant = self
            .ws_get_group_auth(
                &input.host_origin,
                &input.host_did,
                &input.group_did,
                &input.channel_space_uri,
            )
            .await
            .map_err(mls_to_js_err)?;
        let _ = self
            .ws_put_space_record_as_group(
                &grant,
                &input.channel_space_uri,
                CHANNEL_COLLECTION,
                &input.channel_rkey,
                &serde_json::to_value(&updated).map_err(|e| JsValue::from_str(&e.to_string()))?,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&ChannelRecordDto::from_record(
            input.channel_rkey,
            input.channel_space_uri,
            updated,
            WorkspaceBindingStatus::Verified,
        ))
    }

    #[wasm_bindgen(js_name = fetchWorkspaceSnapshot)]
    pub async fn fetch_workspace_snapshot(
        &self,
        host_origin: String,
        host_did: String,
        group_did: String,
        extra_channel_space_uris_js: JsValue,
    ) -> Result<JsValue, JsValue> {
        let extra_uris: Vec<String> = if extra_channel_space_uris_js.is_null()
            || extra_channel_space_uris_js.is_undefined()
        {
            Vec::new()
        } else {
            serde_wasm_bindgen::from_value(extra_channel_space_uris_js)
                .map_err(|e| JsValue::from_str(&format!("invalid extraChannelSpaceUris: {e}")))?
        };
        let snapshot = self
            .ws_fetch_workspace_snapshot(&host_origin, &host_did, &group_did, &extra_uris)
            .await
            .map_err(mls_to_js_err)?;
        let local_bindings = self.collect_local_channel_bindings();
        let members = snapshot
            .members
            .iter()
            .map(|(did, roles)| WorkspaceMemberEntryDto {
                did: did.clone(),
                mapped_mls_role: map_atgrp_roles_to_mls_role(roles, &snapshot.role_definitions),
                roles: roles.clone(),
            })
            .collect();
        let channel_spaces = snapshot
            .channel_spaces
            .into_iter()
            .map(|space| {
                let space_uri = space.space_uri;
                let channels = space
                    .channels
                    .into_iter()
                    .map(|(rkey, rec)| {
                        let status = match local_bindings.get(&rec.conversation_id) {
                            Some(local) => verify_two_way_workspace_binding(
                                &rec.conversation_id,
                                &local.sequencer_did,
                                local.workspace_binding.as_ref(),
                                local.role_at_origin.as_deref(),
                                WorkspaceSpaceRecordObservation::Found {
                                    group_did: &snapshot.group_did,
                                    channel_space_uri: &space_uri,
                                    channel_rkey: &rkey,
                                    record_conversation_id: &rec.conversation_id,
                                    record_sequencer_did: &rec.sequencer_did,
                                },
                            ),
                            None => WorkspaceBindingStatus::UnverifiedWorkspaceBinding {
                                reason: "channel not yet joined locally; two-way binding will be verified upon join".into(),
                            },
                        };
                        ChannelRecordDto::from_record(rkey, space_uri.clone(), rec, status)
                    })
                    .collect();
                WorkspaceChannelSpaceDto {
                    space_uri,
                    channels,
                }
            })
            .collect();
        to_js_val(&WorkspaceSnapshotDto {
            group_did: snapshot.group_did,
            members,
            channel_spaces,
        })
    }

    #[wasm_bindgen(js_name = inspectWorkspaceChannelDrift)]
    pub async fn inspect_workspace_channel_drift(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
        channel_space_uri: String,
        channel_rkey: String,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        let snapshot = self
            .ws_fetch_workspace_snapshot(
                &host_origin,
                &host_did,
                &group_did,
                std::slice::from_ref(&channel_space_uri),
            )
            .await
            .map_err(mls_to_js_err)?;
        let (binding, role_at_origin, sequencer_did) = self
            .load_channel_binding_and_sequencer(&conversation_id)
            .map_err(mls_to_js_err)?;
        let binding = binding.ok_or_else(|| {
            mls_to_js_err(MLSError::InvalidState(
                "UnverifiedWorkspaceBinding: conversation carries no workspaceBinding".into(),
            ))
        })?;
        if binding.group_did != group_did
            || binding.channel_space_uri != channel_space_uri
            || binding.channel_rkey != channel_rkey
        {
            return Err(mls_to_js_err(MLSError::InvalidState(format!(
                "UnverifiedWorkspaceBinding: caller channel coordinates ({group_did}, {channel_space_uri}, {channel_rkey}) do not match MLS binding ({}, {}, {})",
                binding.group_did, binding.channel_space_uri, binding.channel_rkey
            ))));
        }
        let mls_roster = self
            .active_mls_role_map(&conversation_id)
            .map_err(mls_to_js_err)?;
        let reconciler = GroupRosterReconciler::new();
        let mut report: WorkspaceDriftReport = reconciler
            .diff_channel(
                &snapshot,
                &binding,
                role_at_origin.as_deref(),
                &conversation_id,
                &sequencer_did,
                &mls_roster,
            )
            .map_err(mls_to_js_err)?;
        report.invite_link_rotation_needed |= self
            .channel_publication_needs_repair(&report, &snapshot, &mls_roster)
            .map_err(mls_to_js_err)?;
        if !report.members_to_remove.is_empty() {
            let mut joined_rosters: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for sp in &snapshot.channel_spaces {
                for (_, rec) in &sp.channels {
                    if let Ok(roster) = self.active_mls_role_map(&rec.conversation_id) {
                        joined_rosters
                            .insert(rec.conversation_id.clone(), roster.into_keys().collect());
                    }
                }
            }
            let mut unjoined = BTreeSet::new();
            for removed_did in &report.members_to_remove {
                let plan = reconciler.plan_workspace_ejection(
                    &snapshot,
                    removed_did,
                    None,
                    &joined_rosters,
                );
                for action in plan.channel_actions {
                    if !action.remove_from_mls_roster && action.conversation_id != conversation_id {
                        unjoined.insert(action.conversation_id);
                    }
                }
            }
            report.affected_unjoined_channels = unjoined.into_iter().collect();
        }
        to_js_val(&report)
    }

    #[wasm_bindgen(js_name = reconcileWorkspaceChannel)]
    pub async fn reconcile_workspace_channel(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
        channel_space_uri: String,
        channel_rkey: String,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        self.require_personal_session_for_mls_ops()
            .map_err(mls_to_js_err)?;
        let snapshot = self
            .ws_fetch_workspace_snapshot(
                &host_origin,
                &host_did,
                &group_did,
                std::slice::from_ref(&channel_space_uri),
            )
            .await
            .map_err(mls_to_js_err)?;
        let (binding, role_at_origin, sequencer_did) = self
            .load_channel_binding_and_sequencer(&conversation_id)
            .map_err(mls_to_js_err)?;
        let binding = binding.ok_or_else(|| {
            mls_to_js_err(MLSError::InvalidState(
                "UnverifiedWorkspaceBinding: conversation carries no workspaceBinding".into(),
            ))
        })?;
        if binding.group_did != group_did
            || binding.channel_space_uri != channel_space_uri
            || binding.channel_rkey != channel_rkey
        {
            return Err(mls_to_js_err(MLSError::InvalidState(format!(
                "UnverifiedWorkspaceBinding: caller channel coordinates ({group_did}, {channel_space_uri}, {channel_rkey}) do not match MLS binding ({}, {}, {})",
                binding.group_did, binding.channel_space_uri, binding.channel_rkey
            ))));
        }
        // Everyone missing from the member list is about to be removed. A list without the caller,
        // who is acting as a member of this workspace, is incomplete or not ours to act on.
        if !snapshot.members.contains_key(&self.account_did) {
            return Err(mls_to_js_err(MLSError::InvalidState(format!(
                "WorkspaceMemberListIncomplete: `{group_did}` member list does not include the caller"
            ))));
        }
        let mls_roster = self
            .active_mls_role_map(&conversation_id)
            .map_err(mls_to_js_err)?;
        let reconciler = GroupRosterReconciler::new();
        let drift = reconciler
            .diff_channel(
                &snapshot,
                &binding,
                role_at_origin.as_deref(),
                &conversation_id,
                &sequencer_did,
                &mls_roster,
            )
            .map_err(mls_to_js_err)?;
        let local_role = mls_roster
            .get(&self.account_did)
            .copied()
            .unwrap_or(MemberRole::Member);

        let needs_rotation = drift.invite_link_rotation_needed
            || self
                .is_invite_link_rotation_pending(&conversation_id)
                .map_err(mls_to_js_err)?;
        if needs_rotation {
            // Recorded before anyone is removed, so a rotation that fails below is retried on the
            // next reconcile even when no drift is left to trigger it.
            self.mark_invite_link_rotation_pending(&conversation_id)
                .map_err(mls_to_js_err)?;
        }

        // One refused change (a moderator cannot remove an admin, for example) must not leave the
        // other ejected members in the channel or their invite link in place.
        let mut first_error: Option<MLSError> = None;
        let mut removed_dids = Vec::new();
        for target_did in &drift.members_to_remove {
            if target_did == &self.account_did {
                continue;
            }
            match self
                .remove_group_member_impl(&conversation_id, target_did)
                .await
            {
                Ok(_) => removed_dids.push(target_did.clone()),
                Err(err) => {
                    first_error.get_or_insert(err);
                }
            }
        }

        let mut updated_roles = Vec::new();
        if local_role == MemberRole::Admin {
            for upd in &drift.role_updates {
                if upd.user_did == self.account_did {
                    continue;
                }
                match self
                    .change_participant_role_impl(
                        &conversation_id,
                        &upd.user_did,
                        upd.desired_mls_role.as_wire_str(),
                    )
                    .await
                {
                    Ok(_) => updated_roles.push(upd.clone()),
                    Err(err) => {
                        first_error.get_or_insert(err);
                    }
                }
            }
        }

        let mut rotated_invite_link_id = None;
        let mut updated_space_record = false;
        if needs_rotation {
            let (new_id, updated) = self
                .ws_rotate_channel_link_and_space_record(
                    &host_origin,
                    &host_did,
                    &group_did,
                    &channel_space_uri,
                    &channel_rkey,
                    &conversation_id,
                )
                .await
                .map_err(mls_to_js_err)?;
            self.clear_invite_link_rotation_pending(&conversation_id)
                .map_err(mls_to_js_err)?;
            rotated_invite_link_id = Some(new_id);
            updated_space_record = updated;
        } else if self
            .channel_publication_needs_repair(&drift, &snapshot, &mls_roster)
            .map_err(mls_to_js_err)?
        {
            (rotated_invite_link_id, updated_space_record) = self
                .resume_channel_publication(&conversation_id)
                .await
                .map_err(mls_to_js_err)?;
        }
        if let Some(err) = first_error {
            return Err(mls_to_js_err(err));
        }

        to_js_val(&ChannelReconciliationOutcome {
            conversation_id,
            channel_space_uri,
            channel_rkey,
            removed_dids,
            updated_roles,
            rotated_invite_link_id,
            updated_channel_space_record: updated_space_record,
        })
    }

    #[wasm_bindgen(js_name = reconcileWorkspaceEjection)]
    pub async fn reconcile_workspace_ejection(
        &self,
        group_did: String,
        host_origin: String,
        host_did: String,
        ejected_did: String,
        ejected_prior_roles_js: JsValue,
    ) -> Result<JsValue, JsValue> {
        self.require_personal_session_for_mls_ops()
            .map_err(mls_to_js_err)?;
        let ejected_prior_roles: Option<Vec<String>> = if ejected_prior_roles_js.is_null()
            || ejected_prior_roles_js.is_undefined()
        {
            None
        } else {
            Some(
                serde_wasm_bindgen::from_value(ejected_prior_roles_js)
                    .map_err(|e| JsValue::from_str(&format!("invalid ejectedPriorRoles: {e}")))?,
            )
        };
        let snapshot = self
            .ws_fetch_workspace_snapshot(&host_origin, &host_did, &group_did, &[])
            .await
            .map_err(mls_to_js_err)?;
        let mut joined_rosters: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for sp in &snapshot.channel_spaces {
            for (_, rec) in &sp.channels {
                if let Ok(roster) = self.active_mls_role_map(&rec.conversation_id) {
                    joined_rosters
                        .insert(rec.conversation_id.clone(), roster.into_keys().collect());
                }
            }
        }
        let reconciler = GroupRosterReconciler::new();
        let plan = reconciler.plan_workspace_ejection(
            &snapshot,
            &ejected_did,
            ejected_prior_roles.as_deref(),
            &joined_rosters,
        );

        let od1c_enforced = self
            .is_od1c_enforcement_enabled_impl()
            .map_err(mls_to_js_err)?;
        // A channel that cannot be handled must not stop the ejected member from being removed
        // from the others, so each failure is kept and reported at the end.
        let mut outcomes = Vec::with_capacity(plan.channel_actions.len());
        let mut first_error: Option<MLSError> = None;
        for action in plan.channel_actions {
            let Some(record_seq_did) = snapshot
                .channel_spaces
                .iter()
                .find(|sp| sp.space_uri == action.channel_space_uri)
                .and_then(|sp| {
                    sp.channels
                        .iter()
                        .find(|(rk, _)| rk == &action.channel_rkey)
                        .map(|(_, rec)| rec.sequencer_did.as_str())
                })
            else {
                first_error.get_or_insert(MLSError::NotAuthorized {
                    reason: format!(
                        "UnverifiedWorkspaceBinding: channel record `{}` missing from `{}` during ejection reconciliation",
                        action.channel_rkey, action.channel_space_uri
                    ),
                });
                continue;
            };
            let is_joined = joined_rosters.contains_key(&action.conversation_id);
            let local = match self.load_channel_binding_and_sequencer(&action.conversation_id) {
                Ok(local) => Some(local),
                Err(err) if !is_joined && !action.remove_from_mls_roster => {
                    if !(od1c_enforced && action.rotate_invite_link) {
                        tracing::warn!(
                            conversation_id = %action.conversation_id,
                            %err,
                            "skipping unjoined channel during workspace ejection reconciliation"
                        );
                        continue;
                    }
                    None
                }
                Err(err) => {
                    first_error.get_or_insert(MLSError::NotAuthorized {
                        reason: format!(
                            "UnverifiedWorkspaceBinding: cannot verify local workspaceBinding for `{}`: {err}",
                            action.conversation_id
                        ),
                    });
                    continue;
                }
            };
            let joined_locally = local.is_some();
            if let Some((local_binding, role_at_origin, local_sequencer_did)) = local {
                let binding_status = verify_two_way_workspace_binding(
                    &action.conversation_id,
                    &local_sequencer_did,
                    local_binding.as_ref(),
                    role_at_origin.as_deref(),
                    WorkspaceSpaceRecordObservation::Found {
                        group_did: &group_did,
                        channel_space_uri: &action.channel_space_uri,
                        channel_rkey: &action.channel_rkey,
                        record_conversation_id: &action.conversation_id,
                        record_sequencer_did: record_seq_did,
                    },
                );
                if binding_status != WorkspaceBindingStatus::Verified {
                    first_error.get_or_insert(MLSError::NotAuthorized {
                        reason: format!(
                            "UnverifiedWorkspaceBinding: refusing workspace ejection mutation on `{}`: {binding_status:?}",
                            action.conversation_id
                        ),
                    });
                    continue;
                }
            }

            if joined_locally && action.rotate_invite_link {
                if let Err(err) = self.mark_invite_link_rotation_pending(&action.conversation_id) {
                    first_error.get_or_insert(err);
                }
            }
            let mut removed_dids = Vec::new();
            if action.remove_from_mls_roster && ejected_did != self.account_did {
                match self
                    .remove_group_member_impl(&action.conversation_id, &ejected_did)
                    .await
                {
                    Ok(_) => removed_dids.push(ejected_did.clone()),
                    Err(err) => {
                        first_error.get_or_insert(err);
                    }
                }
            }
            let mut rotated = None;
            if action.rotate_invite_link {
                match self
                    .ws_rotate_channel_link_and_space_record(
                        &host_origin,
                        &host_did,
                        &group_did,
                        &action.channel_space_uri,
                        &action.channel_rkey,
                        &action.conversation_id,
                    )
                    .await
                {
                    Ok(done) => {
                        if joined_locally {
                            if let Err(err) =
                                self.clear_invite_link_rotation_pending(&action.conversation_id)
                            {
                                first_error.get_or_insert(err);
                            }
                        }
                        rotated = Some(done);
                    }
                    // The ejected member may still hold the old link, so the caller has to know
                    // that it was not replaced.
                    Err(err) => {
                        first_error.get_or_insert(err);
                        if !joined_locally {
                            continue;
                        }
                    }
                }
            }
            let (rotated_id, updated_space) = match rotated {
                Some((id, updated)) => (Some(id), updated),
                None => (None, false),
            };
            outcomes.push(ChannelReconciliationOutcome {
                conversation_id: action.conversation_id,
                channel_space_uri: action.channel_space_uri,
                channel_rkey: action.channel_rkey,
                removed_dids,
                updated_roles: Vec::new(),
                rotated_invite_link_id: rotated_id,
                updated_channel_space_record: updated_space,
            });
        }
        if let Some(err) = first_error {
            return Err(mls_to_js_err(err));
        }
        to_js_val(&outcomes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn group_host_origins_must_be_public_https() {
        assert_eq!(
            xrpc_url("https://groups.example/", "org.atgrp.getGroup").unwrap(),
            "https://groups.example/xrpc/org.atgrp.getGroup"
        );
        for unsafe_origin in [
            "http://groups.example",
            "https://localhost",
            "https://10.0.0.5",
            "https://user@groups.example",
            "https://groups.example?next=1",
            "https://groups.example/path",
        ] {
            assert!(xrpc_url(unsafe_origin, "org.atgrp.getGroup").is_err());
        }
    }

    #[wasm_bindgen_test]
    fn group_host_did_must_match_its_origin() {
        assert_eq!(
            group_host_audience("https://Groups.example/", "did:web:groups.example").unwrap(),
            format!("did:web:groups.example#{GROUP_SERVICE_FRAGMENT}")
        );
        assert!(group_host_audience(
            "https://groups.example:8443",
            "did:web:groups.example%3A8443"
        )
        .is_ok());
        for (origin, did) in [
            ("https://evil.example", "did:web:victim.example"),
            ("https://groups.example", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"),
        ] {
            assert!(group_host_audience(origin, did).is_err());
        }
    }

    const GROUP: &str = "did:plc:group123456789012345678";
    const CHANNEL: &str = "11111111-2222-4333-8444-555555555555";

    pub(super) fn test_client() -> WasmMlsClient {
        WasmMlsClient::open_in_memory_for_test(
            "did:plc:alice123456789012345678".into(),
            "00000000-0000-4000-8000-000000000001".into(),
            "did:web:chat.example".into(),
            "https://chat.example".into(),
            "https://pds.example".into(),
            "ab".repeat(32),
        )
        .expect("open in-memory client")
    }

    #[wasm_bindgen_test]
    fn cached_group_host_expires_and_must_be_a_public_origin() {
        let client = test_client();
        let put = |origin: &str, cached_at_ms: Option<i64>| {
            let raw = json!({
                "hostOrigin": origin,
                "hostDid": "did:web:groups.example",
                "cachedAtMs": cached_at_ms,
            })
            .to_string();
            client
                .require_db_mls()
                .unwrap()
                .write_tx(|tx| {
                    tx.put_account_meta(&format!("workspace_host_hint:{GROUP}"), &raw, now_ms())
                })
                .unwrap();
            client.load_workspace_host_hint(GROUP).unwrap()
        };
        let now = now_ms();
        assert_eq!(
            put("https://groups.example", Some(now - 60_000)),
            Some((
                "https://groups.example".to_owned(),
                "did:web:groups.example".to_owned()
            ))
        );
        for cached_at in [None, Some(now - 15 * 60 * 1_000), Some(now + 120_000)] {
            assert_eq!(
                put("https://groups.example", cached_at),
                None,
                "{cached_at:?}"
            );
        }
        assert_eq!(put("https://10.0.0.5", Some(now)), None);
        assert!(client
            .store_workspace_host_hint(GROUP, "http://groups.example", "did:web:groups.example")
            .is_err());
    }

    #[wasm_bindgen_test]
    fn pending_link_rotation_is_kept_until_cleared() {
        let client = test_client();
        assert!(!client.is_invite_link_rotation_pending(CHANNEL).unwrap());
        client.mark_invite_link_rotation_pending(CHANNEL).unwrap();
        assert!(client.is_invite_link_rotation_pending(CHANNEL).unwrap());
        client.clear_invite_link_rotation_pending(CHANNEL).unwrap();
        assert!(!client.is_invite_link_rotation_pending(CHANNEL).unwrap());
    }

    #[wasm_bindgen_test]
    async fn a_channel_without_a_binding_admits_nobody() {
        let client = test_client();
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
                })
            })
            .unwrap();
        let bob = "did:plc:bob12345678901234567890";
        assert!(client.workspace_admits_add(CHANNEL, bob).await.unwrap());
        client
            .require_db_mls()
            .unwrap()
            .write_tx(|tx| {
                tx.put_account_meta(
                    &crate::security_policy::conversation_kind_key(CHANNEL),
                    "channel",
                    0,
                )
            })
            .unwrap();
        assert!(!client.workspace_admits_add(CHANNEL, bob).await.unwrap());
    }

    #[wasm_bindgen_test]
    fn repeated_page_cursor_is_an_error() {
        let mut seen = BTreeSet::new();
        assert_eq!(
            next_page_cursor("list", Some("a".into()), &mut seen).unwrap(),
            Some("a".to_owned())
        );
        assert_eq!(
            next_page_cursor("list", Some(String::new()), &mut seen).unwrap(),
            None
        );
        assert_eq!(next_page_cursor("list", None, &mut seen).unwrap(), None);
        assert!(next_page_cursor("list", Some("b".into()), &mut seen).is_ok());
        assert!(next_page_cursor("list", Some("a".into()), &mut seen).is_err());
    }

    #[wasm_bindgen_test]
    fn wasm_session_routing_and_binding_helpers_round_trip() {
        let session = to_js_val(&SessionIdentityContext {
            session_did: "did:plc:group123456789012345678".into(),
            approving_member_did: Some("did:plc:alice123456789012345678".into()),
        })
        .expect("serialize session");
        let routing_js = resolve_mls_actor_identity_js(session.clone()).expect("resolve");
        let routing: MlsSessionRouting =
            serde_wasm_bindgen::from_value(routing_js).expect("deserialize routing");
        assert_eq!(
            routing,
            MlsSessionRouting::RouteToApprovingMember {
                group_did: "did:plc:group123456789012345678".into(),
                member_did: "did:plc:alice123456789012345678".into(),
            }
        );
        assert!(require_personal_mls_identity_js(session).is_err());

        let binding = WorkspaceBinding {
            group_did: "did:plc:group123456789012345678".into(),
            channel_space_uri: channels_space_uri_js(
                "did:plc:group123456789012345678".into(),
                "default".into(),
            ),
            channel_rkey: "3m2a4b5c6d7e8".into(),
            channel_mode: "mls".into(),
            history_policy: ChannelHistoryPolicy::Shared,
            history_rolling_days: None,
            post_policy: ChannelPostPolicy::AllMembers,
            predecessor_conversation_id: None,
        };
        validate_workspace_binding_js(to_js_val(&binding).unwrap()).expect("valid binding");
    }
}

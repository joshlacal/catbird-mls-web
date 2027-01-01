//! Target-independent security and authorization policies for `catbird-mls-web`.
//!
//! Compiled on both native hosts (`cargo test`) and `wasm32-unknown-unknown` so the exact
//! OpenMLS `0x0010` `StagedCommit`↔`manifest` validator, service-auth parser, archive-policy
//! classifier, C33 direct-request acceptance guard, and `Retry-After` clamp are tested against
//! real OpenMLS `0x0010` state on host CI as well as inside the WASM client.

use std::collections::BTreeSet;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use openmls::prelude::{MlsGroup, Sender, StagedCommit};
use openmls_traits::crypto::OpenMlsCrypto;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum response body accepted from `com.atproto.server.getServiceAuth` (`16 KiB`).
pub const MAX_SERVICE_AUTH_RESPONSE_BYTES: usize = 16 * 1024;

/// Canonical ATProto service fragment for `mls-ds` service-auth tokens.
pub const DELIVERY_SERVICE_FRAGMENT: &str = "atproto_mls";

/// Bounded page size when scanning/flushing `labyrinth_queue` per conversation.
pub const LABYRINTH_FLUSH_PAGE_LIMIT: usize = 100;

/// Durable outbound `labyrinth_queue` ceiling before refusing new outbound sends (`4,096` items).
pub const MAX_OUTBOUND_ARCHIVE_QUEUE_ITEMS: usize = 4_096;

/// Durable outbound `labyrinth_queue` byte ceiling before refusing new outbound sends (`64 MiB`).
pub const MAX_OUTBOUND_ARCHIVE_QUEUE_BYTES: usize = 64 * 1024 * 1024;

/// Hard ceiling across outbound + inbound witness `labyrinth_queue` rows (`8,192` items).
/// Inbound `sync_conversation_entries` drops new witness copies past this cap without failing sync,
/// while recording `unflushed_witness_floor_seq` so `I14` ack clamping stays intact.
pub const MAX_TOTAL_ARCHIVE_QUEUE_ITEMS: usize = 8_192;

/// Hard byte ceiling across outbound + inbound witness `labyrinth_queue` rows (`128 MiB`).
pub const MAX_TOTAL_ARCHIVE_QUEUE_BYTES: usize = 128 * 1024 * 1024;

/// Maximum `Retry-After` backoff accepted or honoured for `getConversations` (`900` seconds).
pub const MAX_INVENTORY_RETRY_AFTER_SECS: u64 = 900;

/// Maximum `Retry-After` backoff in milliseconds (`900,000` ms).
pub const MAX_INVENTORY_RETRY_AFTER_MS: i64 = 900_000;

/// TTL for cached PDS-verified peer device keys (`60_000` ms = 60 seconds).
pub const PDS_DEVICE_KEY_CACHE_TTL_MS: i64 = 60_000;

/// Fresh cache-first read TTL for SQLite-cached DID documents (`300_000` ms = 5 minutes).
pub const DID_DOC_FRESH_READ_TTL_MS: i64 = 5 * 60 * 1000;

/// Fresh cache-first read TTL for SQLite-cached proven `blue.catbird.chat.declaration` records
/// (`300_000` ms = 5 minutes).
pub const DECLARATION_FRESH_READ_TTL_MS: i64 = 5 * 60 * 1000;

/// Default wall-clock deadline per browser HTTP request (`30_000` ms).
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 30_000;

/// Maximum response body for public Bluesky profile/search/opt-in endpoints (`2 MiB`).
pub const MAX_PUBLIC_API_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum response body per `com.atproto.repo.listRecords` page (`4 MiB`).
pub const MAX_PDS_LIST_RECORDS_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum non-2xx error body retained for diagnostics (`64 KiB`).
pub const MAX_HTTP_ERROR_EXCERPT_BYTES: usize = 64 * 1024;

/// Sequenced Commit transition kinds verified before `merge_staged_commit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitKindPolicy {
    CommitTransition,
    LeaveCommitFulfillment,
    LeafRecoveryFulfillment,
    BatchMembershipFulfillment,
}

/// Failure category returned by [`verify_commit_manifest_and_authorization`] so `wasm32` callers
/// map directly to the canonical `MLSError` variant (`RosterUnverified`, `InsufficientPermissions`,
/// or `Cryptography`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitAuthError {
    RosterUnverified { conversation_id: String },
    InsufficientPermissions(String),
    Rejected(String),
}

impl std::fmt::Display for CommitAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RosterUnverified { conversation_id } => {
                write!(f, "no verified roster for conversation {conversation_id}")
            }
            Self::InsufficientPermissions(msg) | Self::Rejected(msg) => f.write_str(msg),
        }
    }
}

/// Extracted proposal summary from an OpenMLS `StagedCommit` prior to `merge_staged_commit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedProposalSummary {
    /// `(user_did, device_id, key_package_ref)` for every `Add` proposal.
    pub adds: Vec<(String, String, Vec<u8>)>,
    /// `(user_did, device_id)` for every `Remove` proposal, resolved against prior `group.members()`.
    pub removes: Vec<(String, String)>,
}

/// Durable record of a verified sequenced `LeaveRequest` (`leaveRequestEntry`), persisted in
/// `account_meta` (`verified_leave_request:{cid}:{leave_request_id}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedLeaveRequestRecord {
    pub conversation_id: String,
    pub leave_request_id: String,
    pub requester_did: String,
    pub prior: Value,
    pub seq: i64,
    #[serde(default)]
    pub cancelled: bool,
    /// When the sequencer ordered the request; `None` in records written before this was kept,
    /// which no batch Commit may answer.
    #[serde(default)]
    pub issued_at_ms: Option<i64>,
}

/// How long a sequenced leave request stays answerable by a batch Commit.
const LEAVE_REQUEST_LIFETIME_MS: i64 = 86_400_000;

impl VerifiedLeaveRequestRecord {
    /// Whether this is the open request `leave_request_id` that `requester_did` signed in `cid`,
    /// at `at_ms`.
    pub fn is_open_request(
        &self,
        cid: &str,
        leave_request_id: &str,
        requester_did: &str,
        at_ms: i64,
    ) -> bool {
        !self.cancelled
            && self.seq > 0
            && self.conversation_id == cid
            && self.leave_request_id == leave_request_id
            && self.requester_did == requester_did
            && self
                .issued_at_ms
                .and_then(|issued| at_ms.checked_sub(issued))
                .is_some_and(|age| (0..LEAVE_REQUEST_LIFETIME_MS).contains(&age))
    }
}

/// The verified leave requests a batch Commit names, and when the sequencer ordered that Commit.
#[derive(Debug, Clone, Copy)]
pub struct BatchLeaveConsents<'a> {
    pub records: &'a [VerifiedLeaveRequestRecord],
    pub sequenced_at_ms: i64,
    /// Channel requests are bound to a generation; any other to the exact prior coordinate.
    pub is_channel: bool,
}

pub fn verified_leave_request_key(cid: &str, leave_request_id: &str) -> String {
    format!("verified_leave_request:{cid}:{leave_request_id}")
}

pub fn unflushed_witness_floor_key(cid: &str) -> String {
    format!("unflushed_witness_floor_seq:{cid}")
}

pub fn conversation_kind_key(cid: &str) -> String {
    format!("conversation_kind:{cid}")
}

/// Parse a `did#device_id` BasicCredential byte slice into `(did, device_id)`.
pub fn split_leaf_credential(identity_bytes: &[u8]) -> Result<(String, String), CommitAuthError> {
    let text = std::str::from_utf8(identity_bytes)
        .map_err(|_| CommitAuthError::Rejected("Commit leaf credential is not UTF-8".into()))?;
    let (did, dev) = text.split_once('#').ok_or_else(|| {
        CommitAuthError::Rejected("Commit leaf credential lacks `#device_id`".into())
    })?;
    if !did.starts_with("did:") || did.contains('#') || dev.is_empty() || dev.contains('#') {
        return Err(CommitAuthError::Rejected(
            "Commit leaf credential has malformed `did#device_id`".into(),
        ));
    }
    Ok((did.to_owned(), dev.to_owned()))
}

/// Decode ATProto `{ "$bytes": "<b64>" }` or bare base64 string into raw bytes.
pub fn decode_wire_bytes(value: &Value) -> Result<Vec<u8>, CommitAuthError> {
    let raw = value
        .as_str()
        .or_else(|| value.get("$bytes").and_then(Value::as_str))
        .ok_or_else(|| CommitAuthError::Rejected("expected base64 or $bytes value".into()))?;
    STANDARD
        .decode(raw)
        .or_else(|_| STANDARD_NO_PAD.decode(raw))
        .or_else(|_| URL_SAFE.decode(raw))
        .or_else(|_| URL_SAFE_NO_PAD.decode(raw))
        .map_err(|_| CommitAuthError::Rejected("invalid base64 in Commit manifest".into()))
}

/// Extract added/removed `(did, device_id)` leaves from `staged` before `merge_staged_commit`,
/// rejecting non-member senders, identity-changing `Update` proposals or inline `UpdatePath`
/// credential swaps, and unsupported proposal types (`PSK`, `ReInit`, `ExternalInit`, `Custom`,
/// `GroupContextExtensions`).
pub fn extract_staged_commit_proposals(
    group: &MlsGroup,
    sender: &Sender,
    staged: &StagedCommit,
    crypto: &impl OpenMlsCrypto,
) -> Result<(StagedProposalSummary, Vec<(String, String)>), CommitAuthError> {
    let Sender::Member(sender_leaf_idx) = sender else {
        return Err(CommitAuthError::InsufficientPermissions(
            "external/non-member Commit rejected".into(),
        ));
    };
    let sender_member = group
        .members()
        .find(|m| m.index == *sender_leaf_idx)
        .ok_or_else(|| CommitAuthError::Rejected("Commit sender leaf missing from group".into()))?;
    if let Some(path_ln) = staged.update_path_leaf_node() {
        if path_ln.credential().serialized_content()
            != sender_member.credential.serialized_content()
        {
            return Err(CommitAuthError::Rejected(
                "Commit UpdatePath changed sender credential identity".into(),
            ));
        }
    }

    if staged.psk_proposals().next().is_some() {
        return Err(CommitAuthError::Rejected(
            "Commit carries forbidden PreSharedKey proposal".into(),
        ));
    }
    for queued in staged.queued_proposals() {
        use openmls::prelude::Proposal;
        match queued.proposal() {
            Proposal::Add(_) | Proposal::Remove(_) | Proposal::Update(_) => {}
            other => {
                return Err(CommitAuthError::Rejected(format!(
                    "Commit carries forbidden MLS proposal kind: {other:?}"
                )));
            }
        }
    }

    let mut prior_leaves = Vec::new();
    for m in group.members() {
        prior_leaves.push(split_leaf_credential(m.credential.serialized_content())?);
    }

    let mut adds = Vec::new();
    let mut seen_adds = BTreeSet::new();
    for queued in staged.add_proposals() {
        let kp = queued.add_proposal().key_package();
        let (did, dev) = split_leaf_credential(kp.leaf_node().credential().serialized_content())?;
        let kp_ref = kp
            .hash_ref(crypto)
            .map_err(|e| CommitAuthError::Rejected(format!("KeyPackage hash_ref failed: {e:?}")))?
            .as_slice()
            .to_vec();
        if !seen_adds.insert((did.clone(), dev.clone())) {
            return Err(CommitAuthError::Rejected(
                "Commit contains duplicate Add proposals for the same device".into(),
            ));
        }
        adds.push((did, dev, kp_ref));
    }

    let mut removes = Vec::new();
    let mut seen_removes = BTreeSet::new();
    for queued in staged.remove_proposals() {
        let removed_idx = queued.remove_proposal().removed();
        let target = group
            .members()
            .find(|m| m.index == removed_idx)
            .ok_or_else(|| {
                CommitAuthError::Rejected("Commit Remove proposal targets unknown leaf".into())
            })?;
        let pair = split_leaf_credential(target.credential.serialized_content())?;
        if !seen_removes.insert(pair.clone()) {
            return Err(CommitAuthError::Rejected(
                "Commit contains duplicate Remove proposals for the same device".into(),
            ));
        }
        removes.push(pair);
    }

    for queued in staged.update_proposals() {
        let Sender::Member(leaf_idx) = queued.sender() else {
            return Err(CommitAuthError::Rejected(
                "Commit Update proposal from non-member sender".into(),
            ));
        };
        let old_member = group
            .members()
            .find(|m| m.index == *leaf_idx)
            .ok_or_else(|| {
                CommitAuthError::Rejected("Commit Update proposal targets unknown leaf".into())
            })?;
        let new_cred = queued.update_proposal().leaf_node().credential();
        if old_member.credential.serialized_content() != new_cred.serialized_content() {
            return Err(CommitAuthError::Rejected(
                "Commit Update proposal changed leaf credential identity".into(),
            ));
        }
    }

    Ok((StagedProposalSummary { adds, removes }, prior_leaves))
}

fn require_active_admin_in_roster(
    roster: Option<&Value>,
    did: &str,
    cid: &str,
) -> Result<(), CommitAuthError> {
    let roster = roster.ok_or_else(|| CommitAuthError::RosterUnverified {
        conversation_id: cid.to_owned(),
    })?;
    if roster[did]["status"] == "active" && roster[did]["role"] == "admin" {
        return Ok(());
    }
    Err(CommitAuthError::InsufficientPermissions(format!(
        "{did} is not an active admin of {cid}"
    )))
}

/// Inputs for [`verify_commit_manifest_and_authorization_with`].
pub struct CommitManifestVerification<'a> {
    pub cid: &'a str,
    pub kind: CommitKindPolicy,
    pub entry_seq: i64,
    pub body: &'a Value,
    pub proposals: &'a StagedProposalSummary,
    pub prior_group_leaves: &'a [(String, String)],
    pub stored_roster: Option<&'a Value>,
    pub verified_prior_leave: Option<&'a VerifiedLeaveRequestRecord>,
    pub canonical_body_prior: Option<&'a Value>,
    /// Consents behind `manifest.leaveRequestIds` of a batch Commit; `None` when none verified.
    pub batch_leaves: Option<BatchLeaveConsents<'a>>,
}

/// Verify 1:1 agreement between OpenMLS `StagedCommit` proposals and `body["manifest"]`,
/// forbid `changeParticipantRole`/`addParticipant` in Commit manifests, and enforce role,
/// prior-`LeaveRequest`, and single-DID `LeafRecoveryFulfillment` invariants (`acf_5ce94929`).
///
/// Compatibility wrapper preserving the positional public Rust API; delegates to
/// [`verify_commit_manifest_and_authorization_with`].
#[allow(clippy::too_many_arguments)]
pub fn verify_commit_manifest_and_authorization(
    cid: &str,
    kind: CommitKindPolicy,
    entry_seq: i64,
    body: &Value,
    proposals: &StagedProposalSummary,
    prior_group_leaves: &[(String, String)],
    stored_roster: Option<&Value>,
    verified_prior_leave: Option<&VerifiedLeaveRequestRecord>,
    canonical_body_prior: Option<&Value>,
) -> Result<(), CommitAuthError> {
    verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
        cid,
        kind,
        entry_seq,
        body,
        proposals,
        prior_group_leaves,
        stored_roster,
        verified_prior_leave,
        canonical_body_prior,
        batch_leaves: None,
    })
}

/// Verify 1:1 agreement between OpenMLS `StagedCommit` proposals and `body["manifest"]`,
/// forbid `changeParticipantRole`/`addParticipant` in Commit manifests, and enforce role,
/// prior-`LeaveRequest`, and single-DID `LeafRecoveryFulfillment` invariants (`acf_5ce94929`).
pub fn verify_commit_manifest_and_authorization_with(
    req: &CommitManifestVerification<'_>,
) -> Result<(), CommitAuthError> {
    let CommitManifestVerification {
        cid,
        kind,
        entry_seq,
        body,
        proposals,
        prior_group_leaves,
        stored_roster,
        verified_prior_leave,
        canonical_body_prior,
        batch_leaves,
    } = *req;
    let actor_did = body["actorDid"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CommitAuthError::Rejected("Commit body missing actorDid".into()))?;
    let actor_dev = body["actorDeviceId"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CommitAuthError::Rejected("Commit body missing actorDeviceId".into()))?;

    let manifest = body
        .get("manifest")
        .and_then(Value::as_object)
        .ok_or_else(|| CommitAuthError::Rejected("Commit body missing manifest object".into()))?;

    // 1. Parse and restrict `manifest.participantChanges`: forbid `changeParticipantRole` and
    //    `addParticipant` in ALL Commit transitions so a peer Commit can never escalate roles or
    //    mutate participant state outside MLS leaf agreement.
    let participant_changes = match manifest.get("participantChanges") {
        None => &[][..],
        Some(v) => v.as_array().map(Vec::as_slice).ok_or_else(|| {
            CommitAuthError::Rejected("Commit manifest.participantChanges must be an array".into())
        })?,
    };
    let mut manifest_removed_participants: Vec<String> = Vec::new();
    let mut seen_removed_participants = BTreeSet::new();
    for change in participant_changes {
        let change_type = change.get("$type").and_then(Value::as_str).unwrap_or("");
        match change_type {
            "blue.catbird.chat.defs#removeParticipant" => {
                let did = change
                    .get("userDid")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CommitAuthError::Rejected("Commit removeParticipant missing userDid".into())
                    })?;
                if !seen_removed_participants.insert(did.to_owned()) {
                    return Err(CommitAuthError::Rejected(
                        "Commit manifest contains duplicate removeParticipant".into(),
                    ));
                }
                manifest_removed_participants.push(did.to_owned());
            }
            "blue.catbird.chat.defs#changeParticipantRole" => {
                return Err(CommitAuthError::InsufficientPermissions(
                    "changeParticipantRole is forbidden in Commit manifests".into(),
                ));
            }
            "blue.catbird.chat.defs#addParticipant" => {
                return Err(CommitAuthError::InsufficientPermissions(
                    "addParticipant is forbidden in Commit manifests".into(),
                ));
            }
            other => {
                return Err(CommitAuthError::Rejected(format!(
                    "unsupported participantChange `{other}` in Commit manifest"
                )));
            }
        }
    }

    // 2. Parse `manifest.leafChanges` and require 1:1 agreement with `StagedCommit` proposals.
    let leaf_changes = manifest
        .get("leafChanges")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            CommitAuthError::Rejected("Commit manifest.leafChanges must be an array".into())
        })?;
    let mut manifest_adds: Vec<(String, String, Vec<u8>, String)> = Vec::new();
    let mut manifest_removes: Vec<(String, String)> = Vec::new();
    let mut seen_manifest_adds = BTreeSet::new();
    let mut seen_manifest_removes = BTreeSet::new();
    for change in leaf_changes {
        let change_type = change.get("$type").and_then(Value::as_str).unwrap_or("");
        let did = change
            .get("userDid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CommitAuthError::Rejected("leafChange missing userDid".into()))?;
        let dev = change
            .get("deviceId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| CommitAuthError::Rejected("leafChange missing deviceId".into()))?;
        match change_type {
            "blue.catbird.chat.defs#addLeafByRecovery" => {
                let req_id = change
                    .get("recoveryRequestId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CommitAuthError::Rejected(
                            "addLeafByRecovery missing recoveryRequestId".into(),
                        )
                    })?;
                let kp_ref = change
                    .get("keyPackageRef")
                    .ok_or_else(|| {
                        CommitAuthError::Rejected("addLeafByRecovery missing keyPackageRef".into())
                    })
                    .and_then(decode_wire_bytes)?;
                if !seen_manifest_adds.insert((did.to_owned(), dev.to_owned())) {
                    return Err(CommitAuthError::Rejected(
                        "duplicate addLeafByRecovery in Commit manifest".into(),
                    ));
                }
                manifest_adds.push((did.to_owned(), dev.to_owned(), kp_ref, req_id.to_owned()));
            }
            "blue.catbird.chat.defs#removeLeaf" => {
                if !seen_manifest_removes.insert((did.to_owned(), dev.to_owned())) {
                    return Err(CommitAuthError::Rejected(
                        "duplicate removeLeaf in Commit manifest".into(),
                    ));
                }
                manifest_removes.push((did.to_owned(), dev.to_owned()));
            }
            other => {
                return Err(CommitAuthError::Rejected(format!(
                    "unsupported leafChange `{other}` in Commit manifest"
                )));
            }
        }
    }

    let mut sorted_staged_adds = proposals.adds.clone();
    sorted_staged_adds.sort();
    let mut sorted_manifest_adds: Vec<(String, String, Vec<u8>)> = manifest_adds
        .iter()
        .map(|(d, dev, kp, _)| (d.clone(), dev.clone(), kp.clone()))
        .collect();
    sorted_manifest_adds.sort();
    if sorted_staged_adds != sorted_manifest_adds {
        return Err(CommitAuthError::Rejected(
            "StagedCommit Add proposals do not match manifest.leafChanges 1:1".into(),
        ));
    }

    let mut sorted_staged_removes = proposals.removes.clone();
    sorted_staged_removes.sort();
    let mut sorted_manifest_removes = manifest_removes.clone();
    sorted_manifest_removes.sort();
    if sorted_staged_removes != sorted_manifest_removes {
        return Err(CommitAuthError::Rejected(
            "StagedCommit Remove proposals do not match manifest.leafChanges 1:1".into(),
        ));
    }

    let removed_set: BTreeSet<(&str, &str)> = proposals
        .removes
        .iter()
        .map(|(d, dev)| (d.as_str(), dev.as_str()))
        .collect();

    // 3. Enforce transition-kind-specific rules.
    match kind {
        CommitKindPolicy::CommitTransition => {
            if !proposals.adds.is_empty() {
                return Err(CommitAuthError::Rejected(
                    "CommitTransition must not carry Add proposals".into(),
                ));
            }
            if manifest.get("welcomeBundle").is_some_and(|v| !v.is_null())
                || manifest
                    .get("leafRecoveryRequestId")
                    .is_some_and(|v| !v.is_null())
            {
                return Err(CommitAuthError::Rejected(
                    "CommitTransition must not carry welcomeBundle or leafRecoveryRequestId".into(),
                ));
            }
            if !manifest_removed_participants.is_empty() {
                return Err(CommitAuthError::Rejected(
                    "CommitTransition must have empty participantChanges; use #policyTransitionBody #removeParticipant".into(),
                ));
            }
            let removes_other_did = proposals.removes.iter().any(|(d, _)| d != actor_did);
            if removes_other_did {
                require_active_admin_in_roster(stored_roster, actor_did, cid)?;
            }
        }
        CommitKindPolicy::LeaveCommitFulfillment => {
            if !proposals.adds.is_empty() {
                return Err(CommitAuthError::Rejected(
                    "LeaveCommitFulfillment must not carry Add proposals".into(),
                ));
            }
            if manifest.get("welcomeBundle").is_some_and(|v| !v.is_null())
                || manifest
                    .get("leafRecoveryRequestId")
                    .is_some_and(|v| !v.is_null())
            {
                return Err(CommitAuthError::Rejected(
                    "LeaveCommitFulfillment must not carry welcomeBundle or leafRecoveryRequestId"
                        .into(),
                ));
            }
            let leave_request_id = body["leaveRequestId"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CommitAuthError::Rejected(
                        "LeaveCommitFulfillment missing leaveRequestId".into(),
                    )
                })?;
            if manifest_removed_participants.len() != 1 {
                return Err(CommitAuthError::Rejected(
                    "LeaveCommitFulfillment must remove exactly one participant".into(),
                ));
            }
            let leaving_did = &manifest_removed_participants[0];
            if leaving_did == actor_did {
                return Err(CommitAuthError::Rejected(
                    "LeaveCommitFulfillment actorDid must differ from leaving requesterDid".into(),
                ));
            }
            if proposals.removes.is_empty()
                || proposals.removes.iter().any(|(d, _)| d != leaving_did)
            {
                return Err(CommitAuthError::Rejected(
                    "LeaveCommitFulfillment Remove proposals must target only leaving requesterDid"
                        .into(),
                ));
            }
            let prior_for_leaver: Vec<(&str, &str)> = prior_group_leaves
                .iter()
                .filter(|(d, _)| d == leaving_did)
                .map(|(d, dev)| (d.as_str(), dev.as_str()))
                .collect();
            if prior_for_leaver.is_empty()
                || !prior_for_leaver
                    .iter()
                    .all(|leaf| removed_set.contains(leaf))
            {
                return Err(CommitAuthError::Rejected(
                    "LeaveCommitFulfillment must remove every current leaf of requesterDid".into(),
                ));
            }
            if let Some(roster) = stored_roster.and_then(Value::as_object) {
                if roster
                    .get(leaving_did)
                    .is_some_and(|row| row["status"] == "active" && row["role"] == "admin")
                {
                    let other_active_admin = roster.iter().any(|(did, row)| {
                        did != leaving_did && row["status"] == "active" && row["role"] == "admin"
                    });
                    if !other_active_admin {
                        return Err(CommitAuthError::InsufficientPermissions(
                            "LeaveCommitFulfillment cannot remove the sole active admin".into(),
                        ));
                    }
                }
            }
            let req = verified_prior_leave.ok_or_else(|| {
                CommitAuthError::InsufficientPermissions(format!(
                    "LeaveCommitFulfillment `{leave_request_id}` has no prior verified LeaveRequest"
                ))
            })?;
            if req.cancelled
                || req.conversation_id != cid
                || req.leave_request_id != leave_request_id
                || &req.requester_did != leaving_did
                || req.seq <= 0
                || req.seq >= entry_seq
            {
                return Err(CommitAuthError::InsufficientPermissions(
                    "LeaveCommitFulfillment does not match an active prior verified LeaveRequest"
                        .into(),
                ));
            }
            if let Some(body_prior) = canonical_body_prior {
                if &req.prior != body_prior {
                    return Err(CommitAuthError::Rejected(
                        "LeaveCommitFulfillment prior coordinate differs from LeaveRequest prior"
                            .into(),
                    ));
                }
            }
        }
        CommitKindPolicy::LeafRecoveryFulfillment => {
            if !manifest_removed_participants.is_empty() {
                return Err(CommitAuthError::Rejected(
                    "LeafRecoveryFulfillment must have empty participantChanges".into(),
                ));
            }
            let recovery_request_id = body["recoveryRequestId"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CommitAuthError::Rejected(
                        "LeafRecoveryFulfillment missing recoveryRequestId".into(),
                    )
                })?;
            if manifest
                .get("leafRecoveryRequestId")
                .and_then(Value::as_str)
                != Some(recovery_request_id)
            {
                return Err(CommitAuthError::Rejected(
                    "LeafRecoveryFulfillment manifest.leafRecoveryRequestId mismatch".into(),
                ));
            }
            if manifest_adds.len() != 1 {
                return Err(CommitAuthError::Rejected(
                    "LeafRecoveryFulfillment must add exactly one leaf".into(),
                ));
            }
            let (target_did, target_dev, kp_ref, manifest_req_id) = &manifest_adds[0];
            if manifest_req_id != recovery_request_id {
                return Err(CommitAuthError::Rejected(
                    "addLeafByRecovery recoveryRequestId mismatch".into(),
                ));
            }
            if (actor_did, actor_dev) == (target_did.as_str(), target_dev.as_str()) {
                return Err(CommitAuthError::Rejected(
                    "LeafRecoveryFulfillment target leaf cannot fulfill its own recovery".into(),
                ));
            }
            if let Some(deliveries) = manifest
                .get("welcomeBundle")
                .and_then(|wb| wb.get("deliveries"))
                .and_then(Value::as_array)
            {
                if deliveries.len() != 1
                    || deliveries[0]["recipientDid"].as_str() != Some(target_did.as_str())
                    || deliveries[0]["recipientDeviceId"].as_str() != Some(target_dev.as_str())
                    || deliveries[0]["provenance"]["recoveryRequestId"].as_str()
                        != Some(recovery_request_id)
                    || decode_wire_bytes(&deliveries[0]["provenance"]["keyPackageRef"]).ok()
                        != Some(kp_ref.clone())
                {
                    return Err(CommitAuthError::Rejected(
                        "LeafRecoveryFulfillment welcomeBundle delivery does not match target leaf"
                            .into(),
                    ));
                }
            } else {
                return Err(CommitAuthError::Rejected(
                    "LeafRecoveryFulfillment missing welcomeBundle.deliveries".into(),
                ));
            }

            let was_in_group = prior_group_leaves
                .iter()
                .any(|(d, dev)| d == target_did && dev == target_dev);
            match proposals.removes.as_slice() {
                [] => {
                    if was_in_group {
                        return Err(CommitAuthError::Rejected(
                            "LeafRecoveryFulfillment add targets a leaf already in the group"
                                .into(),
                        ));
                    }
                    if let Some(roster) = stored_roster {
                        if roster[target_did.as_str()]["status"] != "active" {
                            return Err(CommitAuthError::InsufficientPermissions(format!(
                                "LeafRecoveryFulfillment target `{target_did}` is not an active participant"
                            )));
                        }
                    }
                }
                [(rem_did, rem_dev)] => {
                    if rem_did != target_did || rem_dev != target_dev || !was_in_group {
                        return Err(CommitAuthError::InsufficientPermissions(
                            "LeafRecoveryFulfillment replace may only remove the exact target (did, deviceId)"
                                .into(),
                        ));
                    }
                    if let Some(roster) = stored_roster {
                        if roster[target_did.as_str()]["status"] != "active" {
                            return Err(CommitAuthError::InsufficientPermissions(format!(
                                "LeafRecoveryFulfillment target `{target_did}` is not an active participant"
                            )));
                        }
                    }
                }
                _ => {
                    return Err(CommitAuthError::InsufficientPermissions(
                        "LeafRecoveryFulfillment must not remove multiple leaves".into(),
                    ));
                }
            }
        }
        CommitKindPolicy::BatchMembershipFulfillment => {
            const MAX_BATCH_MEMBERSHIP_ITEMS: usize = 64;
            if manifest_adds.is_empty()
                && manifest_removes.is_empty()
                && manifest_removed_participants.is_empty()
            {
                return Err(CommitAuthError::Rejected(
                    "BatchMembershipFulfillment must carry at least one leaf or participant change"
                        .into(),
                ));
            }
            let recovery_ids: BTreeSet<&str> = manifest
                .get("recoveryRequestIds")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let leave_ids: BTreeSet<&str> = manifest
                .get("leaveRequestIds")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if manifest_adds.len() > MAX_BATCH_MEMBERSHIP_ITEMS
                || manifest_removes.len() > MAX_BATCH_MEMBERSHIP_ITEMS * 8
                || recovery_ids.len() + leave_ids.len() + manifest_removed_participants.len()
                    > MAX_BATCH_MEMBERSHIP_ITEMS * 2
            {
                return Err(CommitAuthError::Rejected(
                    "BatchMembershipFulfillment exceeds batch size cap".into(),
                ));
            }
            if manifest_adds.is_empty() {
                if manifest.get("welcomeBundle").is_some_and(|v| !v.is_null()) {
                    return Err(CommitAuthError::Rejected(
                        "BatchMembershipFulfillment without Adds must not carry welcomeBundle"
                            .into(),
                    ));
                }
            } else {
                let deliveries = manifest
                    .get("welcomeBundle")
                    .and_then(|wb| wb.get("deliveries"))
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        CommitAuthError::Rejected(
                            "BatchMembershipFulfillment with Adds missing welcomeBundle.deliveries"
                                .into(),
                        )
                    })?;
                if deliveries.len() != manifest_adds.len() {
                    return Err(CommitAuthError::Rejected(
                        "BatchMembershipFulfillment welcomeBundle.deliveries count differs from Adds"
                            .into(),
                    ));
                }
                for (target_did, target_dev, kp_ref, req_id) in &manifest_adds {
                    if !recovery_ids.contains(req_id.as_str()) {
                        return Err(CommitAuthError::Rejected(
                            "BatchMembershipFulfillment addLeafByRecovery recoveryRequestId not in manifest.recoveryRequestIds"
                                .into(),
                        ));
                    }
                    if (actor_did, actor_dev) == (target_did.as_str(), target_dev.as_str()) {
                        return Err(CommitAuthError::Rejected(
                            "BatchMembershipFulfillment target leaf cannot fulfill its own recovery"
                                .into(),
                        ));
                    }
                    let matched_delivery = deliveries.iter().any(|d| {
                        d["recipientDid"].as_str() == Some(target_did.as_str())
                            && d["recipientDeviceId"].as_str() == Some(target_dev.as_str())
                            && d["recoveryRequestId"].as_str() == Some(req_id.as_str())
                            && decode_wire_bytes(&d["keyPackageRef"]).ok().as_ref() == Some(kp_ref)
                    });
                    if !matched_delivery {
                        return Err(CommitAuthError::Rejected(
                            "BatchMembershipFulfillment welcomeBundle delivery does not match addLeafByRecovery"
                                .into(),
                        ));
                    }
                }
            }
            for removed_did in &manifest_removed_participants {
                if removed_did == actor_did {
                    return Err(CommitAuthError::Rejected(
                        "BatchMembershipFulfillment actorDid cannot remove self".into(),
                    ));
                }
                let prior_for_did: Vec<(&str, &str)> = prior_group_leaves
                    .iter()
                    .filter(|(d, _)| d == removed_did)
                    .map(|(d, dev)| (d.as_str(), dev.as_str()))
                    .collect();
                if prior_for_did.is_empty()
                    || !prior_for_did.iter().all(|leaf| removed_set.contains(leaf))
                {
                    return Err(CommitAuthError::Rejected(
                        "BatchMembershipFulfillment removeParticipant must remove every current leaf"
                            .into(),
                    ));
                }
            }
            let added_set: BTreeSet<(&str, &str)> = manifest_adds
                .iter()
                .map(|(d, dev, _, _)| (d.as_str(), dev.as_str()))
                .collect();
            let voluntary_leavers = verify_batch_participant_removals(
                req,
                &manifest_removed_participants,
                &leave_ids,
                batch_leaves,
            )?;
            // Any non-replace leaf removal of another DID not covered by its own verified leave
            // request requires admin or moderator authority in the verified roster.
            let has_non_replace_other_removal = proposals.removes.iter().any(|(d, dev)| {
                d != actor_did
                    && !added_set.contains(&(d.as_str(), dev.as_str()))
                    && !voluntary_leavers.contains(d.as_str())
            });
            if has_non_replace_other_removal {
                let Some(roster) = stored_roster.and_then(Value::as_object) else {
                    return Err(CommitAuthError::RosterUnverified {
                        conversation_id: cid.to_owned(),
                    });
                };
                let actor_row = roster.get(actor_did);
                let actor_role = actor_row
                    .filter(|row| row["status"] == "active")
                    .and_then(|row| row["role"].as_str());
                if !matches!(actor_role, Some("admin" | "moderator")) {
                    return Err(CommitAuthError::InsufficientPermissions(format!(
                        "BatchMembershipFulfillment leaf/participant removal requires active admin or moderator in {cid}"
                    )));
                }
                if actor_role == Some("moderator") {
                    for (rem_did, rem_dev) in &proposals.removes {
                        if rem_did != actor_did
                            && !added_set.contains(&(rem_did.as_str(), rem_dev.as_str()))
                            && roster.get(rem_did).is_some_and(|row| {
                                row["status"] == "active" && row["role"] == "admin"
                            })
                        {
                            return Err(CommitAuthError::InsufficientPermissions(format!(
                                "ChannelModeratorCannotRemoveAdmin: moderator {actor_did} cannot remove admin {rem_did}"
                            )));
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// Check the participants a batch Commit removes: every one is active in the verified roster,
/// every `leaveRequestIds` entry is the open, verified request of one of them, and an active admin
/// stays behind. Returns those who asked to leave.
fn verify_batch_participant_removals(
    req: &CommitManifestVerification<'_>,
    removed_participants: &[String],
    leave_ids: &BTreeSet<&str>,
    batch_leaves: Option<BatchLeaveConsents<'_>>,
) -> Result<BTreeSet<String>, CommitAuthError> {
    let mut voluntary = BTreeSet::new();
    for leave_id in leave_ids {
        let leaver = batch_leaves.and_then(|consents| {
            consents.records.iter().find(|record| {
                let bound = if consents.is_channel {
                    record.prior["generation"] == req.body["prior"]["generation"]
                } else {
                    req.canonical_body_prior == Some(&record.prior)
                };
                bound
                    && record.seq < req.entry_seq
                    && removed_participants.contains(&record.requester_did)
                    && record.is_open_request(
                        req.cid,
                        leave_id,
                        &record.requester_did,
                        consents.sequenced_at_ms,
                    )
            })
        });
        let Some(leaver) = leaver else {
            return Err(CommitAuthError::InsufficientPermissions(format!(
                "BatchMembershipFulfillment leaveRequestId `{leave_id}` has no open verified LeaveRequest"
            )));
        };
        voluntary.insert(leaver.requester_did.clone());
    }
    if removed_participants.is_empty() {
        return Ok(voluntary);
    }
    let roster = req
        .stored_roster
        .and_then(Value::as_object)
        .ok_or_else(|| CommitAuthError::RosterUnverified {
            conversation_id: req.cid.to_owned(),
        })?;
    let is_active_admin = |row: &Value| row["status"] == "active" && row["role"] == "admin";
    let mut removes_admin = false;
    for did in removed_participants {
        let row = roster
            .get(did)
            .filter(|row| row["status"] == "active")
            .ok_or_else(|| {
                CommitAuthError::Rejected(
                    "BatchMembershipFulfillment removeParticipant target is not active".into(),
                )
            })?;
        removes_admin |= is_active_admin(row);
    }
    if removes_admin
        && !roster
            .iter()
            .any(|(did, row)| is_active_admin(row) && !removed_participants.contains(did))
    {
        return Err(CommitAuthError::InsufficientPermissions(
            "BatchMembershipFulfillment cannot remove the last active admin".into(),
        ));
    }
    Ok(voluntary)
}

/// Format the canonical `mls-ds` `getServiceAuth` `aud` parameter (`<bare_ds_did>#atproto_mls`),
/// rejecting empty or non-`did:` inputs (`acf_95965bf9`).
pub fn format_ds_service_auth_audience(home_ds_did: &str) -> Result<String, String> {
    let bare = home_ds_did.trim().split('#').next().unwrap_or("").trim();
    if !bare.starts_with("did:") || bare.len() <= 4 {
        return Err("home_ds_did is missing or not a valid DID".into());
    }
    Ok(format!("{bare}#{DELIVERY_SERVICE_FRAGMENT}"))
}

/// Parse and validate a `com.atproto.server.getServiceAuth` response (`acf_95965bf9`):
/// - requires 2xx HTTP status,
/// - caps body at [`MAX_SERVICE_AUTH_RESPONSE_BYTES`] (`16 KiB`),
/// - requires a non-empty `"token"` string distinct from the caller's `session_token`
///   (never falls back to forwarding the PDS session bearer!).
pub fn parse_service_auth_response(
    status: u16,
    body: &[u8],
    session_token: &str,
) -> Result<String, String> {
    if !(200..300).contains(&status) {
        return Err(format!("getServiceAuth failed with HTTP {status}"));
    }
    if body.len() > MAX_SERVICE_AUTH_RESPONSE_BYTES {
        return Err(format!(
            "getServiceAuth response exceeded {MAX_SERVICE_AUTH_RESPONSE_BYTES}-byte ceiling ({} bytes)",
            body.len()
        ));
    }
    let parsed: Value = serde_json::from_slice(body)
        .map_err(|e| format!("getServiceAuth response JSON invalid: {e}"))?;
    let tok = parsed
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "getServiceAuth response missing non-empty token".to_string())?;
    if !session_token.trim().is_empty() && tok == session_token.trim() {
        return Err(
            "getServiceAuth returned raw PDS session token; refusing to leak session bearer".into(),
        );
    }
    Ok(tok.to_owned())
}

/// Shared JSON-value check for whether an archive frame tightens history-backup policy
/// (`acf_bb2c3500`). Malformed or non-object values return `true` (fail-closed).
pub(crate) fn value_tightens_policy(value: Option<&Value>) -> bool {
    let Some(Value::Object(obj)) = value else {
        return true;
    };
    if let Some(no_backup) = obj.get("noBackup") {
        if no_backup.as_bool() != Some(false) {
            return true;
        }
    }
    if let Some(change) = obj.get("historyBackupChange") {
        if change.as_bool() != Some(true) {
            return true;
        }
    }
    false
}

/// JSON-parsed check for whether a queued Labyrinth archive frame tightens history-backup policy
/// (`acf_bb2c3500`).
///
/// Replaces lexical `String::contains("noBackup" | "historyBackupChange")`, which both missed
/// JSON Unicode-escaped keys such as `"no\u0042ackup": true` and false-triggered on ordinary chat
/// messages mentioning those words in `"text"`. Malformed JSON returns `true` (fail-closed).
pub fn frame_tightens_policy(frame_json: &str) -> bool {
    let parsed = serde_json::from_str::<Value>(frame_json).ok();
    value_tightens_policy(parsed.as_ref())
}

/// Enforce the durable outbound `labyrinth_queue` ceiling (`acf_a07ca74f`).
pub fn check_outbound_archive_queue_capacity(
    current_items: usize,
    current_bytes: usize,
    next_payload_bytes: usize,
) -> Result<(), &'static str> {
    if current_items >= MAX_OUTBOUND_ARCHIVE_QUEUE_ITEMS
        || current_bytes.saturating_add(next_payload_bytes) > MAX_OUTBOUND_ARCHIVE_QUEUE_BYTES
    {
        return Err("LabyrinthArchiveQueueFull");
    }
    Ok(())
}

/// Check whether an inbound witness archive copy fits within the total `labyrinth_queue` ceiling
/// (`acf_a07ca74f`).
pub fn witness_archive_queue_has_capacity(
    current_items: usize,
    current_bytes: usize,
    next_payload_bytes: usize,
) -> bool {
    current_items < MAX_TOTAL_ARCHIVE_QUEUE_ITEMS
        && current_bytes.saturating_add(next_payload_bytes) <= MAX_TOTAL_ARCHIVE_QUEUE_BYTES
}

/// True only when an `applyWrites` non-2xx response is an explicit ATProto `RecordAlreadyExists`
/// JSON error (`acf_d5c49aa0`). Bare HTTP `409` or `InvalidSwap` / gateway `409` HTML returns `false`.
pub fn is_record_already_exists_response(status: u16, body: &[u8]) -> bool {
    if !matches!(status, 400 | 409) {
        return false;
    }
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
        .as_deref()
        == Some("RecordAlreadyExists")
}

/// Parse persisted `authorized_device_keys:{did}` JSON rows from `account_meta` into a
/// `device_id -> 32-byte Ed25519 signature public key` map for witness cross-checks.
///
/// Accepts both the camelCase WASM persistence format (`deviceId` + base64 `signaturePublicKey`)
/// and the snake_case desktop format (`device_id` + byte-array / base64 / `$bytes` `signature_public_key`).
pub fn parse_authorized_device_keys_json(raw: &str) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let Ok(entries) = serde_json::from_str::<Vec<Value>>(raw) else {
        return out;
    };
    for entry in entries {
        let Some(dev_id) = entry
            .get("deviceId")
            .or_else(|| entry.get("device_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(pk_val) = entry
            .get("signaturePublicKey")
            .or_else(|| entry.get("signature_public_key"))
        else {
            continue;
        };
        let bytes = if let Some(arr) = pk_val.as_array() {
            let collected: Vec<u8> = arr
                .iter()
                .filter_map(|v| v.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            if collected.len() == arr.len() && collected.len() == 32 {
                Some(collected)
            } else {
                None
            }
        } else {
            decode_wire_bytes(pk_val).ok().filter(|b| b.len() == 32)
        };
        if let Some(pk) = bytes {
            out.insert(dev_id.to_owned(), pk);
        }
    }
    out
}

/// View of a local `requests` row for `directRequestAcceptanceEntry` verification (`acf_bfa03f0f`).
#[derive(Debug, Clone, Copy)]
pub struct DirectRequestAcceptanceRecordView<'a> {
    pub request_id: &'a str,
    pub conversation_id: &'a str,
    pub recipient_did: &'a str,
    pub consent: &'a str,
}

/// Validate that a synced `directRequestAcceptanceEntry` targets an existing, non-group,
/// pending/accepted local direct request and was authored by its `recipient_did` (`acf_bfa03f0f`).
pub fn validate_synced_direct_request_acceptance_target(
    cid: &str,
    conversation_kind: Option<&str>,
    stored_roster: Option<&Value>,
    request: Option<DirectRequestAcceptanceRecordView<'_>>,
    actor_did: Option<&str>,
    body_request_id: Option<&str>,
) -> Result<(), &'static str> {
    if matches!(conversation_kind, Some("group" | "channel")) {
        return Err("directRequestAcceptanceEntry rejected on group conversation");
    }
    if let Some(roster_obj) = stored_roster.and_then(Value::as_object) {
        if roster_obj.len() > 2
            || roster_obj
                .values()
                .any(|row| row.get("role").and_then(Value::as_str) == Some("member"))
        {
            return Err("directRequestAcceptanceEntry rejected on group roster");
        }
    }
    let Some(req) = request else {
        return Err("directRequestAcceptanceEntry has no matching local direct request");
    };
    if req.conversation_id != cid || req.request_id.is_empty() || req.recipient_did.is_empty() {
        return Err("local direct request row is malformed or for another conversation");
    }
    if !matches!(
        req.consent,
        "pending" | "incomingPending" | "outgoingPending" | "accepted"
    ) {
        return Err("local direct request is not in an acceptable consent state");
    }
    if actor_did != Some(req.recipient_did) || body_request_id != Some(req.request_id) {
        return Err("not the recipient's acceptance of this request");
    }
    Ok(())
}

/// Parse an ASCII integer `Retry-After` header and clamp it to `[1, 900]` seconds (`acf_cb71d30e`).
pub fn parse_clamped_retry_after_secs(header: Option<&str>) -> Option<u64> {
    let trimmed = header?.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if trimmed.bytes().all(|b| b == b'0') {
        return None;
    }
    let secs = trimmed
        .parse::<u64>()
        .unwrap_or(MAX_INVENTORY_RETRY_AFTER_SECS)
        .min(MAX_INVENTORY_RETRY_AFTER_SECS);
    Some(secs)
}

/// Compute a clamped `inventory_retry_at_ms` deadline (`<= now_ms + 900_000`) (`acf_cb71d30e`).
pub fn compute_clamped_retry_deadline_ms(now_ms: i64, retry_after_secs: u64) -> i64 {
    let clamped_secs = retry_after_secs.min(MAX_INVENTORY_RETRY_AFTER_SECS);
    let delay_ms = (clamped_secs as i64).saturating_mul(1_000);
    now_ms.saturating_add(delay_ms)
}

/// Clamp a stored `inventory_retry_at_ms` value on read (`acf_cb71d30e`), signaling `true` when
/// an out-of-bounds value (`> now_ms + 900_000`, e.g. a poisoned `i64::MAX` row) should be
/// rewritten in `account_meta` so it expires cleanly after 900s instead of sliding forever.
pub fn clamp_stored_retry_deadline_ms(now_ms: i64, stored_deadline_ms: i64) -> (i64, bool) {
    if stored_deadline_ms <= 0 {
        return (0, false);
    }
    let max_deadline = now_ms.saturating_add(MAX_INVENTORY_RETRY_AFTER_MS);
    if stored_deadline_ms > max_deadline {
        (max_deadline, true)
    } else {
        (stored_deadline_ms, false)
    }
}

/// Check whether a cached PDS device-key entry is within the 60s TTL (`acf_314eb14b`).
pub fn is_pds_device_key_cache_fresh(now_ms: i64, verified_at_ms: i64) -> bool {
    (0..PDS_DEVICE_KEY_CACHE_TTL_MS).contains(&now_ms.saturating_sub(verified_at_ms))
}

/// Check whether a SQLite-cached DID document is within the 5-minute fresh-read TTL.
pub fn is_did_doc_cache_fresh(now_ms: i64, fetched_at_ms: i64) -> bool {
    (0..DID_DOC_FRESH_READ_TTL_MS).contains(&now_ms.saturating_sub(fetched_at_ms))
}

/// Check whether a SQLite-cached proven `blue.catbird.chat.declaration` entry is within the
/// 5-minute fresh-read TTL.
pub fn is_declaration_cache_fresh(now_ms: i64, proven_at_ms: i64) -> bool {
    (0..DECLARATION_FRESH_READ_TTL_MS).contains(&now_ms.saturating_sub(proven_at_ms))
}

/// Static raster image MIME types permitted for avatars and image attachments,
/// aligned with `blue.catbird.chat.defs` (`image/png`, `image/jpeg`, `image/webp`,
/// `image/gif`, `image/avif`, `image/heic`). Active or scriptable formats such as
/// `image/svg+xml` and `text/html` are explicitly excluded to prevent same-origin XSS.
pub const ALLOWED_RASTER_IMAGE_MIMES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "image/avif",
    "image/heic",
];

/// Validate and canonicalize a raster image MIME type against [`ALLOWED_RASTER_IMAGE_MIMES`].
///
/// Rejects control characters (including CR/LF/NUL/tabs), MIME parameters (`;`), empty values,
/// and any non-allowlisted media type. Trims leading/trailing ASCII spaces and returns the
/// canonical lowercase static MIME string on success.
pub fn validate_raster_image_mime(raw: &str) -> Result<&'static str, String> {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err("image content type contains control characters".into());
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() {
        return Err("image content type is empty".into());
    }
    if trimmed.contains(';') {
        return Err("image content type must not include parameters".into());
    }
    let lowered = trimmed.to_ascii_lowercase();
    for &allowed in ALLOWED_RASTER_IMAGE_MIMES {
        if lowered == allowed {
            return Ok(allowed);
        }
    }
    Err(format!("disallowed image content type: {trimmed}"))
}

/// Sanitize an optional avatar MIME type, returning `Ok(None)` when absent and
/// `Ok(Some(canonical))` when present and allowlisted.
pub fn validate_optional_raster_image_mime(
    raw: Option<&str>,
) -> Result<Option<&'static str>, String> {
    match raw {
        None => Ok(None),
        Some(value) => validate_raster_image_mime(value).map(Some),
    }
}

/// Audio MIME types permitted for voice message attachments.
/// Active or scriptable formats such as `text/html` and `image/svg+xml` are explicitly excluded.
pub const ALLOWED_AUDIO_MIMES: &[&str] = &[
    "audio/webm",
    "audio/ogg",
    "audio/mpeg",
    "audio/mp4",
    "audio/aac",
    "audio/wav",
    "audio/flac",
];

const AUDIO_CONTAINER_MIMES: &[&str] = &["audio/webm", "audio/ogg", "audio/mp4"];
const ALLOWED_AUDIO_CODECS: &[&str] = &[
    "opus",
    "vorbis",
    "flac",
    "aac",
    "mp4a.40.2",
    "mp4a.40.5",
    "mp4a.40.29",
    "pcm",
];
const DEFAULT_SAFE_AUDIO_MIME: &str = "audio/mp4";
const DEFAULT_SAFE_IMAGE_MIME: &str = "image/jpeg";

/// Validate and canonicalize an audio MIME type against [`ALLOWED_AUDIO_MIMES`].
///
/// Rejects control characters (including CR/LF/NUL/tabs), empty values, active or non-allowlisted
/// media types, and arbitrary parameters. Container formats (`audio/webm`, `audio/ogg`,
/// `audio/mp4`) may optionally carry a single safe `codecs=...` parameter.
pub fn validate_audio_mime(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err("audio content type contains control characters".into());
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() {
        return Err("audio content type is empty".into());
    }
    let mut parts = trimmed.split(';');
    let base_raw = parts.next().unwrap_or("").trim_matches(' ');
    let base = base_raw.to_ascii_lowercase();
    let Some(&canonical_base) = ALLOWED_AUDIO_MIMES.iter().find(|&&m| m == base) else {
        return Err(format!("disallowed audio content type: {trimmed}"));
    };

    let Some(param_part) = parts.next() else {
        return Ok(canonical_base.to_string());
    };
    if parts.next().is_some() {
        return Err(format!(
            "audio content type has unsupported parameters: {trimmed}"
        ));
    }
    if !AUDIO_CONTAINER_MIMES.contains(&canonical_base) {
        return Err(format!(
            "audio content type must not include parameters: {trimmed}"
        ));
    }
    let param = param_part.trim_matches(' ');
    let Some((name, value)) = param.split_once('=') else {
        return Err(format!(
            "audio content type has malformed parameter: {trimmed}"
        ));
    };
    if !name.trim_matches(' ').eq_ignore_ascii_case("codecs") {
        return Err(format!(
            "audio content type only permits codecs parameter: {trimmed}"
        ));
    }
    let mut codec_str = value.trim_matches(' ');
    if codec_str.len() >= 2 && codec_str.starts_with('"') && codec_str.ends_with('"') {
        codec_str = codec_str[1..codec_str.len() - 1].trim_matches(' ');
    }
    if codec_str.is_empty() {
        return Err(format!("audio content type has empty codecs: {trimmed}"));
    }
    let mut canonical_codecs = Vec::new();
    for raw_codec in codec_str.split(',') {
        let codec = raw_codec.trim_matches(' ').to_ascii_lowercase();
        if !ALLOWED_AUDIO_CODECS.contains(&codec.as_str()) {
            return Err(format!("disallowed audio codec in content type: {trimmed}"));
        }
        canonical_codecs.push(codec);
    }
    Ok(format!(
        "{canonical_base};codecs={}",
        canonical_codecs.join(",")
    ))
}

/// Validate a media attachment upload MIME type against either [`ALLOWED_RASTER_IMAGE_MIMES`] or
/// [`ALLOWED_AUDIO_MIMES`], returning the canonical lowercase MIME string.
pub fn validate_media_attachment_mime(raw: &str) -> Result<String, String> {
    if let Ok(img) = validate_raster_image_mime(raw) {
        return Ok(img.to_string());
    }
    if let Ok(audio) = validate_audio_mime(raw) {
        return Ok(audio);
    }
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err("attachment content type contains control characters".into());
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() {
        return Err("attachment content type is empty".into());
    }
    Err(format!("disallowed attachment content type: {trimmed}"))
}

/// Returns `true` when `raw` is a safe wire attachment locator (`at:...`, `demo:...`, or an opaque
/// identifier without a URI scheme) and rejects browser-resolvable URI schemes such as `data:`,
/// `blob:`, `http:`, `https:`, `javascript:`, `vbscript:`, `file:`, or protocol-relative `//`.
pub fn is_safe_attachment_blob_id(raw: &str) -> bool {
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") {
        return false;
    }
    if let Some(colon_idx) = trimmed.find(':') {
        let prefix = &trimmed[..colon_idx];
        let mut chars = prefix.chars();
        let is_uri_scheme = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if is_uri_scheme {
            return prefix.eq_ignore_ascii_case("at") || prefix.eq_ignore_ascii_case("demo");
        }
    }
    true
}

fn sanitize_embed_fields(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    is_audio: bool,
) -> bool {
    let mut changed = false;
    for key in ["blob_id", "blobId"] {
        if let Some(val) = obj.get_mut(key) {
            let safe = val
                .as_str()
                .map(is_safe_attachment_blob_id)
                .unwrap_or(false);
            if !safe && val.as_str() != Some("") {
                *val = serde_json::Value::String(String::new());
                changed = true;
            }
        }
    }
    for key in ["content_type", "contentType"] {
        if let Some(val) = obj.get_mut(key) {
            let valid = if is_audio {
                val.as_str()
                    .and_then(|s| validate_audio_mime(s).ok())
                    .is_some()
            } else {
                val.as_str()
                    .and_then(|s| validate_raster_image_mime(s).ok())
                    .is_some()
            };
            if !valid {
                let fallback = if is_audio {
                    DEFAULT_SAFE_AUDIO_MIME
                } else {
                    DEFAULT_SAFE_IMAGE_MIME
                };
                *val = serde_json::Value::String(fallback.to_string());
                changed = true;
            }
        }
    }
    changed
}

/// Validate inbound decrypted MLS `plaintext_json` and neutralize any image/audio embed containing
/// disallowed `blob_id` URI schemes (such as `data:`, `blob:`, `http:`, `https:`, `javascript:`)
/// or non-allowlisted MIME types before consumers read it from SQLite.
///
/// Valid messages (including non-media messages and compliant image/audio embeds) are returned
/// untouched via `Cow::Borrowed` so archive frame equality is preserved.
pub fn sanitize_inbound_media_embed_json(plaintext_json: &str) -> std::borrow::Cow<'_, str> {
    let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(plaintext_json) else {
        return std::borrow::Cow::Borrowed(plaintext_json);
    };
    let Some(embed) = parsed.get_mut("embed").and_then(|v| v.as_object_mut()) else {
        return std::borrow::Cow::Borrowed(plaintext_json);
    };
    let Some(embed_type) = embed.get("type").and_then(|v| v.as_str()) else {
        return std::borrow::Cow::Borrowed(plaintext_json);
    };
    let is_audio = match embed_type {
        "image" => false,
        "audio" => true,
        _ => return std::borrow::Cow::Borrowed(plaintext_json),
    };
    let mut changed = false;
    if let Some(data_obj) = embed.get_mut("data").and_then(|v| v.as_object_mut()) {
        changed |= sanitize_embed_fields(data_obj, is_audio);
    } else {
        changed |= sanitize_embed_fields(embed, is_audio);
    }
    if !changed {
        return std::borrow::Cow::Borrowed(plaintext_json);
    }
    match serde_json::to_string(&parsed) {
        Ok(sanitized) => std::borrow::Cow::Owned(sanitized),
        Err(_) => std::borrow::Cow::Borrowed(plaintext_json),
    }
}

/// Returns `true` only when `roster` is a verified stored roster object in which `actor_did` is
/// marked with `status == "active"` and `role == "admin"`. Fails closed (`false`) when `roster`
/// is `None`, not a JSON object, or does not list `actor_did` as an active admin.
pub fn is_verified_active_admin(roster: Option<&serde_json::Value>, actor_did: &str) -> bool {
    let Some(entry) = roster
        .and_then(serde_json::Value::as_object)
        .and_then(|map| map.get(actor_did))
    else {
        return false;
    };
    entry["status"].as_str() == Some("active") && entry["role"].as_str() == Some("admin")
}

/// Returns `true` only when `roster` is a verified stored roster in which `actor_did` is an
/// active admin. Used to gate `MetadataTransition` loosening of `historyBackup` from `false` to
/// `true` (`17596a00` / SOL `a070d8e3`): both non-admin members and devices with an unverified
/// (`None`) roster fail closed (`false`).
pub fn metadata_transition_may_loosen_history_backup(
    roster: Option<&serde_json::Value>,
    actor_did: &str,
) -> bool {
    is_verified_active_admin(roster, actor_did)
}

fn skip_json_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

fn scan_json_string(bytes: &[u8], start: usize) -> Result<usize, String> {
    if bytes.get(start) != Some(&b'"') {
        return Err("expected JSON string".into());
    }
    let mut i = start + 1;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escape {
            escape = false;
        } else if b == b'\\' {
            escape = true;
        } else if b == b'"' {
            return Ok(i + 1);
        }
        i += 1;
    }
    Err("unterminated JSON string".into())
}

fn scan_json_value(bytes: &[u8], start: usize) -> Result<usize, String> {
    let Some(&first) = bytes.get(start) else {
        return Err("unexpected end of JSON value".into());
    };
    match first {
        b'"' => scan_json_string(bytes, start),
        b'{' | b'[' => {
            let mut i = start;
            let mut depth = 0usize;
            let mut in_string = false;
            let mut escape = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_string {
                    if escape {
                        escape = false;
                    } else if b == b'\\' {
                        escape = true;
                    } else if b == b'"' {
                        in_string = false;
                    }
                } else {
                    match b {
                        b'"' => in_string = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth
                                .checked_sub(1)
                                .ok_or_else(|| "unbalanced JSON container".to_string())?;
                            if depth == 0 {
                                return Ok(i + 1);
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            Err("unterminated JSON container".into())
        }
        _ => {
            let mut i = start;
            while i < bytes.len()
                && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b',' | b'}' | b']')
            {
                i += 1;
            }
            if i == start {
                return Err("empty JSON value".into());
            }
            Ok(i)
        }
    }
}

/// Extract the raw JSON value slice for a top-level field `target_key` from a
/// validated JSON object string without re-serializing or re-ordering keys.
///
/// Used by `verify_golden_transcript_json` to compute `wire_digest_blake3` over
/// the exact original `wire_frames` key order and by `wasm_archive` to batch
/// `applyWrites` entries without enabling `serde_json`'s `raw_value` feature.
pub fn extract_top_level_json_field_raw<'a>(
    raw_json: &'a str,
    target_key: &str,
) -> Result<&'a str, String> {
    let bytes = raw_json.as_bytes();
    let mut i = skip_json_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return Err("expected top-level JSON object".into());
    }
    i = skip_json_ws(bytes, i + 1);
    if bytes.get(i) == Some(&b'}') {
        return Err(format!("missing top-level JSON field `{target_key}`"));
    }
    loop {
        let key_start = i;
        let key_end = scan_json_string(bytes, key_start)?;
        let decoded_key: String = serde_json::from_str(&raw_json[key_start..key_end])
            .map_err(|e| format!("invalid JSON object key: {e}"))?;
        i = skip_json_ws(bytes, key_end);
        if bytes.get(i) != Some(&b':') {
            return Err("expected ':' after JSON object key".into());
        }
        let val_start = skip_json_ws(bytes, i + 1);
        let val_end = scan_json_value(bytes, val_start)?;
        if decoded_key == target_key {
            return Ok(&raw_json[val_start..val_end]);
        }
        i = skip_json_ws(bytes, val_end);
        match bytes.get(i) {
            Some(&b',') => {
                i = skip_json_ws(bytes, i + 1);
            }
            Some(&b'}') => {
                return Err(format!("missing top-level JSON field `{target_key}`"));
            }
            _ => return Err("expected ',' or '}' in top-level JSON object".into()),
        }
    }
}

/// Extract the raw JSON value slice of the first element of a JSON array string
/// without deserializing its contents into a `serde_json::Value` tree.
pub fn extract_first_json_array_element_raw(raw_array: &str) -> Result<&str, String> {
    let bytes = raw_array.as_bytes();
    let i = skip_json_ws(bytes, 0);
    if bytes.get(i) != Some(&b'[') {
        return Err("expected JSON array".into());
    }
    let elem_start = skip_json_ws(bytes, i + 1);
    if bytes.get(elem_start) == Some(&b']') {
        return Err("empty JSON array".into());
    }
    let elem_end = scan_json_value(bytes, elem_start)?;
    let next = skip_json_ws(bytes, elem_end);
    if !matches!(bytes.get(next), Some(&b',') | Some(&b']')) {
        return Err("expected ',' or ']' after JSON array element".into());
    }
    Ok(&raw_array[elem_start..elem_end])
}

/// Local fail-closed validation error for `#changeParticipantRole` policy transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleTransitionPolicyError {
    DirectConversationForbidden,
    RosterUnverified,
    NotActiveAdmin,
    TargetNotParticipant,
    TargetNotActive,
    LastAdminRequired,
    InvalidRole(String),
}

impl std::fmt::Display for RoleTransitionPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DirectConversationForbidden => {
                write!(f, "DirectParticipantMutationForbidden: role changes are only allowed in group conversations")
            }
            Self::RosterUnverified => {
                write!(
                    f,
                    "RosterUnverified: verified conversation roster is not yet available"
                )
            }
            Self::NotActiveAdmin => {
                write!(
                    f,
                    "Forbidden: only an active group admin can change member roles"
                )
            }
            Self::TargetNotParticipant => {
                write!(
                    f,
                    "NotParticipant: target user is not a member of this group"
                )
            }
            Self::TargetNotActive => {
                write!(f, "PendingParticipantRoleChangeForbidden: pending group participants cannot have their role changed until active")
            }
            Self::LastAdminRequired => {
                write!(f, "LastAdminRequired: cannot demote the last active admin")
            }
            Self::InvalidRole(role) => {
                write!(f, "InvalidRole: unsupported participant role `{role}`")
            }
        }
    }
}

/// Validates a `#changeParticipantRole` policy transition against local conversation state
/// before signing or submitting an HTTP request.
///
/// Enforces:
/// 1. Group-only (direct conversations reject every role mutation).
/// 2. Verified roster is present and caller is an active admin.
/// 3. Target is an active participant in the group (pending participants cannot be promoted/demoted).
/// 4. Target role is `"admin"` or `"member"`, or `"moderator"` in a channel.
/// 5. Demoting an active admin leaves at least one active admin in the group.
pub fn validate_role_transition_request(
    conversation_kind: Option<&str>,
    stored_roster: Option<&Value>,
    actor_did: &str,
    target_did: &str,
    target_role: &str,
) -> Result<(), RoleTransitionPolicyError> {
    let role_allowed = matches!(target_role, "admin" | "member")
        || (target_role == "moderator" && conversation_kind == Some("channel"));
    if !role_allowed {
        return Err(RoleTransitionPolicyError::InvalidRole(
            target_role.to_owned(),
        ));
    }
    if conversation_kind == Some("direct") {
        return Err(RoleTransitionPolicyError::DirectConversationForbidden);
    }
    let roster_obj = stored_roster
        .and_then(Value::as_object)
        .ok_or(RoleTransitionPolicyError::RosterUnverified)?;

    let actor_is_active_admin = roster_obj.get(actor_did).is_some_and(|row| {
        row["status"].as_str() == Some("active") && row["role"].as_str() == Some("admin")
    });
    if !actor_is_active_admin {
        return Err(RoleTransitionPolicyError::NotActiveAdmin);
    }

    let target_row = roster_obj
        .get(target_did)
        .ok_or(RoleTransitionPolicyError::TargetNotParticipant)?;
    if target_row["status"].as_str() != Some("active") {
        return Err(RoleTransitionPolicyError::TargetNotActive);
    }

    if target_role != "admin" && target_row["role"].as_str() == Some("admin") {
        let active_admin_count = roster_obj
            .values()
            .filter(|row| {
                row["status"].as_str() == Some("active") && row["role"].as_str() == Some("admin")
            })
            .count();
        if active_admin_count <= 1 {
            return Err(RoleTransitionPolicyError::LastAdminRequired);
        }
    }

    Ok(())
}

/// Builds a `#policyTransitionBody` (`CATBIRD-CHAT-POLICY\0`) carrying a single
/// `#changeParticipantRole` mutation, incrementing `prior.stateVersion` by exactly 1.
#[allow(clippy::too_many_arguments)]
pub fn build_change_participant_role_policy_body(
    transition_id: &str,
    actor_did: &str,
    actor_device_id: &str,
    key_id: &str,
    auth_generation: i64,
    prior: &Value,
    target_did: &str,
    target_role: &str,
    signed_at: &str,
) -> Result<(Value, Value), String> {
    if !matches!(target_role, "admin" | "moderator" | "member") {
        return Err(format!("unsupported participant role `{target_role}`"));
    }
    let prior_sv = prior["stateVersion"]
        .as_i64()
        .ok_or_else(|| "prior coordinates missing integer stateVersion".to_owned())?;
    let next_sv = prior_sv
        .checked_add(1)
        .ok_or_else(|| "stateVersion overflow".to_owned())?;
    let mut next = prior.clone();
    next["stateVersion"] = serde_json::json!(next_sv);
    let body = serde_json::json!({
        "$type": "blue.catbird.chat.defs#policyTransitionBody",
        "signatureDomain": "CATBIRD-CHAT-POLICY\0",
        "transitionId": transition_id,
        "idempotencyKey": transition_id,
        "actorDid": actor_did,
        "actorDeviceId": actor_device_id,
        "keyId": key_id,
        "authGeneration": auth_generation,
        "prior": prior,
        "next": next,
        "participantChanges": [{
            "$type": "blue.catbird.chat.defs#changeParticipantRole",
            "userDid": target_did,
            "role": target_role,
        }],
        "signedAt": signed_at,
    });
    Ok((body, next))
}

fn is_safe_public_ipv4(octets: [u8; 4]) -> bool {
    !(octets[0] == 0
        || octets[0] == 10
        || (octets[0] == 100 && (64..=127).contains(&octets[1]))
        || octets[0] == 127
        || (octets[0] == 169 && octets[1] == 254)
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        || (octets[0] >= 224 && octets[0] <= 239)
        || octets[0] >= 240)
}

/// Returns `true` when `raw_host` is a publicly routable hostname or IP address, rejecting
/// `localhost`, `.localhost`, `.local`, `.internal`, `.onion`, loopback, private, link-local,
/// CGNAT, multicast, reserved, and documentation IP ranges (including IPv4-mapped IPv6).
pub fn is_safe_public_host(raw_host: &str) -> bool {
    let trimmed = raw_host.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let host = unbracketed.to_ascii_lowercase();
    let host_no_trailing_dot = host.trim_end_matches('.');
    if host_no_trailing_dot.is_empty() {
        return false;
    }
    if host_no_trailing_dot == "localhost"
        || host_no_trailing_dot.ends_with(".localhost")
        || host_no_trailing_dot.ends_with(".local")
        || host_no_trailing_dot.ends_with(".internal")
        || host_no_trailing_dot.ends_with(".onion")
    {
        return false;
    }
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => is_safe_public_ipv4(v4.octets()),
            std::net::IpAddr::V6(v6) => {
                let octets = v6.octets();
                if octets == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                    || octets == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                    || octets[0] == 0xff
                    || (octets[0] & 0xfe) == 0xfc
                    || (octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80)
                {
                    return false;
                }
                if octets[0..10] == [0; 10] && octets[10] == 0xff && octets[11] == 0xff {
                    let v4_octets = [octets[12], octets[13], octets[14], octets[15]];
                    return is_safe_public_ipv4(v4_octets);
                }
                true
            }
        };
    }
    // Non-IP hostname: reject delimiters or brackets that should never appear in a DNS host.
    if host_no_trailing_dot.contains(['/', '\\', '?', '#', '@', ':', '%', '[', ']']) {
        return false;
    }
    true
}

/// Normalize an endpoint URL by stripping the default HTTPS `:443` port from the authority so
/// equivalent URLs (`https://example.com:443/xrpc/...` and `https://example.com/xrpc/...`) match.
pub fn normalize_endpoint(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("https://") {
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let host_port = &rest[..auth_end];
        let suffix = &rest[auth_end..];
        if let Some(host) = host_port.strip_suffix(":443") {
            return format!("https://{host}{suffix}");
        }
    }
    url.to_string()
}

/// Compare two endpoint URLs after normalizing the default HTTPS `:443` port.
pub fn endpoints_match(actual: &str, expected: &str) -> bool {
    normalize_endpoint(actual) == normalize_endpoint(expected)
}

/// Validate that `raw` is a safe public `https://` endpoint URL with no embedded credentials,
/// query string, fragment, control characters, backslashes, or port `0`, returning the normalized
/// endpoint without trailing slashes.
pub fn validate_https_endpoint(raw: &str) -> Result<String, String> {
    if raw.bytes().any(|b| b.is_ascii_control()) || raw.contains('\\') {
        return Err("endpoint must not contain control characters or backslashes".into());
    }
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| "endpoint must use https scheme".to_string())?;
    if rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return Err("endpoint must not contain query, fragment, or credentials".into());
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("endpoint URL is invalid: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("endpoint must use https scheme".into());
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("endpoint must not contain query, fragment, or credentials".into());
    }
    if parsed.port() == Some(0) {
        return Err("invalid port 0 in endpoint".into());
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "endpoint host is missing".to_string())?;
    if !is_safe_public_host(host) {
        return Err("endpoint host is unsafe or private".into());
    }
    Ok(normalize_endpoint(parsed.as_str().trim_end_matches('/')))
}

/// Action chosen for `leave_conversation_impl` purely from verified local state
/// (`conversation_closed:{cid}`, `conversation_kind:{cid}`, `stored_roster`, local MLS group
/// leaves, and `conversation_coords:{cid}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalLeaveAction {
    /// Conversation is already closed or retired in verified local state.
    AlreadyClosed,
    /// Conversation is a `direct` chat or a 1-member solo-admin `group` and should be closed via
    /// `close_conversation_live`.
    CloseConversation { conversation_kind: String },
    /// Active multi-member group participant with zero local MLS leaves -> `#zeroLeafLeaveBody`.
    ZeroLeafLeave,
    /// Active multi-member group participant with at least one local MLS leaf -> `#leaveRequestBody`.
    DurableLeaveRequest,
}

/// Failure category returned by [`decide_local_leave_action`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalLeaveDecisionError {
    /// Required verified local state (`conversation_kind`, `stored_roster`, or
    /// `conversation_coords`) is missing. Callers should run verified entry sync first and fail
    /// closed if verified state remains unavailable.
    MissingVerifiedState(&'static str),
    /// Sole active admin in a multi-member group cannot leave without closing or promoting another
    /// admin.
    LastAdminCannotLeave,
    /// Verified local roster does not list `own_did` as an active or pending participant.
    NotActiveParticipant,
    /// Local `conversation_kind:{cid}` is not `"direct"`, `"group"`, or `"channel"`.
    UnsupportedConversationKind(String),
}

/// Decide how `leave_conversation_impl` should proceed using ONLY verified local state.
///
/// Unsigned fields from `getConversationState` (`lifecycle`, `conversationKind`, `participants`,
/// `leaves`, `coordinates`) must never be passed into this function.
pub fn decide_local_leave_action(
    is_locally_closed: bool,
    local_conversation_kind: Option<&str>,
    local_coords: Option<&Value>,
    stored_roster: Option<&Value>,
    own_did: &str,
    own_leaf_count: u64,
) -> Result<LocalLeaveAction, LocalLeaveDecisionError> {
    if is_locally_closed {
        return Ok(LocalLeaveAction::AlreadyClosed);
    }
    if let Some(coords) = local_coords {
        if coords["lifecycle"].as_str() != Some("active") {
            return Ok(LocalLeaveAction::AlreadyClosed);
        }
    }
    let kind = local_conversation_kind.ok_or(LocalLeaveDecisionError::MissingVerifiedState(
        "verified local conversation_kind missing",
    ))?;
    if !matches!(kind, "direct" | "group" | "channel") {
        return Err(LocalLeaveDecisionError::UnsupportedConversationKind(
            kind.to_owned(),
        ));
    }
    if local_coords.is_none() {
        return Err(LocalLeaveDecisionError::MissingVerifiedState(
            "verified local conversation_coords missing",
        ));
    }
    let roster = stored_roster.and_then(Value::as_object).ok_or(
        LocalLeaveDecisionError::MissingVerifiedState("verified local roster missing"),
    )?;
    let Some(own) = roster.get(own_did) else {
        return Err(LocalLeaveDecisionError::NotActiveParticipant);
    };
    let own_status = own["status"].as_str();
    if !matches!(own_status, Some("active" | "pending")) {
        return Err(LocalLeaveDecisionError::NotActiveParticipant);
    }
    let active_admin = own_status == Some("active") && own["role"].as_str() == Some("admin");
    let active_participant_count = roster
        .values()
        .filter(|row| matches!(row["status"].as_str(), Some("active" | "pending")))
        .count();
    let close = kind == "direct" || (active_participant_count <= 1 && active_admin);
    if matches!(kind, "group" | "channel") && !close && active_admin {
        let another_active_admin = roster.iter().any(|(did, row)| {
            did != own_did
                && row["status"].as_str() == Some("active")
                && row["role"].as_str() == Some("admin")
        });
        if !another_active_admin {
            return Err(LocalLeaveDecisionError::LastAdminCannotLeave);
        }
    }
    if close {
        Ok(LocalLeaveAction::CloseConversation {
            conversation_kind: kind.to_owned(),
        })
    } else if own_leaf_count == 0 {
        Ok(LocalLeaveAction::ZeroLeafLeave)
    } else {
        Ok(LocalLeaveAction::DurableLeaveRequest)
    }
}

/// Returns `true` only when `record` is an uncancelled verified `LeaveRequest` record for
/// `(cid, leave_request_id, own_did)` whose canonical `prior` coordinate equals
/// `canonical_local_coords`.
pub fn matches_verified_own_pending_leave(
    record: &VerifiedLeaveRequestRecord,
    cid: &str,
    leave_request_id: &str,
    own_did: &str,
    canonical_record_prior: &Value,
    canonical_local_coords: &Value,
) -> bool {
    !record.cancelled
        && record.seq > 0
        && record.conversation_id == cid
        && record.leave_request_id == leave_request_id
        && record.requester_did == own_did
        && canonical_record_prior == canonical_local_coords
}

/// Inputs for [`validate_outbound_leave_fulfillment_with`].
pub struct OutboundLeaveFulfillmentCheck<'a> {
    pub cid: &'a str,
    pub local_conversation_kind: Option<&'a str>,
    pub local_coords: Option<&'a Value>,
    pub stored_roster: Option<&'a Value>,
    pub own_did: &'a str,
    pub requester_did: &'a str,
    pub leave_request_id: &'a str,
    pub verified_record: Option<&'a VerifiedLeaveRequestRecord>,
    pub canonical_record_prior: Option<&'a Value>,
}

/// Validate that a pending group leave request hint may be fulfilled by signing a
/// `#leaveCommitFulfillmentBody` commit, gating every check on verified local state and a
/// verified `VerifiedLeaveRequestRecord`.
///
/// Compatibility wrapper preserving the positional public Rust API; delegates to
/// [`validate_outbound_leave_fulfillment_with`].
#[allow(clippy::too_many_arguments)]
pub fn validate_outbound_leave_fulfillment(
    cid: &str,
    local_conversation_kind: Option<&str>,
    local_coords: Option<&Value>,
    stored_roster: Option<&Value>,
    own_did: &str,
    requester_did: &str,
    leave_request_id: &str,
    verified_record: Option<&VerifiedLeaveRequestRecord>,
    canonical_record_prior: Option<&Value>,
) -> Result<(), CommitAuthError> {
    validate_outbound_leave_fulfillment_with(&OutboundLeaveFulfillmentCheck {
        cid,
        local_conversation_kind,
        local_coords,
        stored_roster,
        own_did,
        requester_did,
        leave_request_id,
        verified_record,
        canonical_record_prior,
    })
}

/// Validate that a pending group leave request hint may be fulfilled by signing a
/// `#leaveCommitFulfillmentBody` commit, gating every check on verified local state and a
/// verified `VerifiedLeaveRequestRecord`.
pub fn validate_outbound_leave_fulfillment_with(
    req: &OutboundLeaveFulfillmentCheck<'_>,
) -> Result<(), CommitAuthError> {
    let OutboundLeaveFulfillmentCheck {
        cid,
        local_conversation_kind,
        local_coords,
        stored_roster,
        own_did,
        requester_did,
        leave_request_id,
        verified_record,
        canonical_record_prior,
    } = *req;
    if !matches!(local_conversation_kind, Some("group" | "channel")) {
        return Err(CommitAuthError::Rejected(
            "outbound leave fulfillment requires verified local group or channel conversation_kind"
                .into(),
        ));
    }
    let coords = local_coords.ok_or_else(|| {
        CommitAuthError::Rejected(
            "outbound leave fulfillment requires verified local conversation_coords".into(),
        )
    })?;
    if coords["lifecycle"].as_str() != Some("active") {
        return Err(CommitAuthError::Rejected(
            "outbound leave fulfillment requires active local conversation_coords".into(),
        ));
    }
    if requester_did.is_empty() || requester_did == own_did {
        return Err(CommitAuthError::Rejected(
            "outbound leave fulfillment cannot target self or empty requester".into(),
        ));
    }
    if leave_request_id.is_empty() {
        return Err(CommitAuthError::Rejected(
            "outbound leave fulfillment missing leaveRequestId".into(),
        ));
    }
    let roster = stored_roster.and_then(Value::as_object).ok_or_else(|| {
        CommitAuthError::RosterUnverified {
            conversation_id: cid.to_owned(),
        }
    })?;
    let Some(req_row) = roster.get(requester_did) else {
        return Err(CommitAuthError::InsufficientPermissions(
            "requester is not in verified local roster".into(),
        ));
    };
    if req_row["status"].as_str() != Some("active") {
        return Err(CommitAuthError::InsufficientPermissions(
            "requester is not an active participant in verified local roster".into(),
        ));
    }
    if req_row["role"].as_str() == Some("admin") {
        let other_active_admin = roster.iter().any(|(did, row)| {
            did != requester_did
                && row["status"].as_str() == Some("active")
                && row["role"].as_str() == Some("admin")
        });
        if !other_active_admin {
            return Err(CommitAuthError::InsufficientPermissions(
                "outbound leave fulfillment cannot remove the sole active admin".into(),
            ));
        }
    }
    let record = verified_record.ok_or_else(|| {
        CommitAuthError::InsufficientPermissions(format!(
            "outbound leave fulfillment `{leave_request_id}` has no verified LeaveRequest record"
        ))
    })?;
    if record.cancelled
        || record.seq <= 0
        || record.conversation_id != cid
        || record.leave_request_id != leave_request_id
        || record.requester_did != requester_did
    {
        return Err(CommitAuthError::InsufficientPermissions(
            "outbound leave fulfillment does not match an active verified LeaveRequest record"
                .into(),
        ));
    }
    if canonical_record_prior != Some(coords) {
        return Err(CommitAuthError::Rejected(
            "verified LeaveRequest prior coordinate does not match local conversation_coords"
                .into(),
        ));
    }
    Ok(())
}

const SIBLING_LEAF_APPROVAL_DOMAIN: &[u8] = b"CATBIRD-CHAT-SIBLING-LEAF-APPROVAL-V1\0";

fn decode_lexicon_bytes_value(v: &Value, field: &str) -> Result<Vec<u8>, String> {
    let encoded = v
        .get("$bytes")
        .and_then(Value::as_str)
        .or_else(|| v.as_str())
        .ok_or_else(|| format!("siblingLeafApproval: {field} must be lexicon $bytes"))?;
    STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
        .or_else(|_| URL_SAFE.decode(encoded))
        .map_err(|_| format!("siblingLeafApproval: invalid base64 in {field}"))
}

fn sibling_leaf_approval_transcript_bytes(
    requester_did: &str,
    requester_device_id: &str,
    requester_signing_public_key: &[u8; 32],
    requester_auth_generation: i64,
    approver_device_id: &str,
    issued_at: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        SIBLING_LEAF_APPROVAL_DOMAIN.len()
            + 4 * 4
            + requester_did.len()
            + requester_device_id.len()
            + 32
            + 8
            + approver_device_id.len()
            + issued_at.len(),
    );
    out.extend_from_slice(SIBLING_LEAF_APPROVAL_DOMAIN);
    for field in [requester_did, requester_device_id] {
        let len = u32::try_from(field.len()).expect("sibling approval field fits in u32");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(requester_signing_public_key);
    out.extend_from_slice(&requester_auth_generation.to_be_bytes());
    for field in [approver_device_id, issued_at] {
        let len = u32::try_from(field.len()).expect("sibling approval field fits in u32");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// Verify a `blue.catbird.chat.defs#siblingLeafApproval` certificate before persisting it as
/// this device's own `OWN_ADMISSION_PROOF_META_KEY`.
///
/// Checks exact JSON structure (9 canonical fields), UUIDv4 `approverDeviceId`, non-self
/// approval, `approverKeyId == base64url(SHA-256(approverSigningPublicKey))`, canonical
/// `issuedAt`, exact match against local `account_did`, `device_id`, `signing_public_key`, and
/// `auth_generation`, and strict Ed25519 signature verification over the canonical transcript.
pub fn verify_own_sibling_leaf_approval_proof(
    proof: &Value,
    expected_account_did: &str,
    expected_device_id: &str,
    expected_signing_public_key: &[u8; 32],
    expected_auth_generation: i64,
) -> Result<(), String> {
    use sha2::{Digest as _, Sha256};

    let refused = |msg: &str| format!("siblingLeafApproval: {msg}");
    let obj = proof.as_object().ok_or_else(|| refused("not an object"))?;
    if obj.get("$type").and_then(Value::as_str)
        != Some("blue.catbird.chat.defs#siblingLeafApproval")
    {
        return Err(refused("unexpected $type"));
    }
    if obj.len() != 9 {
        return Err(refused("unexpected field count"));
    }
    let approver_device_id = obj
        .get("approverDeviceId")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("missing approverDeviceId"))?;
    let approver_uuid = uuid::Uuid::parse_str(approver_device_id)
        .ok()
        .filter(|u| u.get_version_num() == 4)
        .ok_or_else(|| refused("approverDeviceId must be a UUIDv4"))?;
    let canonical_approver = approver_uuid.hyphenated().to_string();
    if approver_device_id != canonical_approver {
        return Err(refused(
            "approverDeviceId must be canonical lowercase UUIDv4",
        ));
    }
    let approver_key_id = obj
        .get("approverKeyId")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("missing approverKeyId"))?;
    let approver_pk_vec = decode_lexicon_bytes_value(
        obj.get("approverSigningPublicKey")
            .ok_or_else(|| refused("missing approverSigningPublicKey"))?,
        "approverSigningPublicKey",
    )?;
    let approver_pk: [u8; 32] = approver_pk_vec
        .try_into()
        .map_err(|_| refused("approverSigningPublicKey must be 32 bytes"))?;
    let requester_device_id = obj
        .get("requesterDeviceId")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("missing requesterDeviceId"))?;
    let requester_pk_vec = decode_lexicon_bytes_value(
        obj.get("requesterSigningPublicKey")
            .ok_or_else(|| refused("missing requesterSigningPublicKey"))?,
        "requesterSigningPublicKey",
    )?;
    let requester_pk: [u8; 32] = requester_pk_vec
        .try_into()
        .map_err(|_| refused("requesterSigningPublicKey must be 32 bytes"))?;
    let requester_auth_gen = obj
        .get("requesterAuthGeneration")
        .and_then(Value::as_i64)
        .ok_or_else(|| refused("missing requesterAuthGeneration"))?;
    let issued_at = obj
        .get("issuedAt")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("missing issuedAt"))?;
    let sig_vec = decode_lexicon_bytes_value(
        obj.get("signature")
            .ok_or_else(|| refused("missing signature"))?,
        "signature",
    )?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| refused("signature must be 64 bytes"))?;

    if approver_device_id == expected_device_id {
        return Err(refused("approverDeviceId cannot equal requesterDeviceId"));
    }
    if approver_pk == *expected_signing_public_key {
        return Err(refused(
            "approverSigningPublicKey cannot equal requesterSigningPublicKey",
        ));
    }
    if requester_device_id != expected_device_id {
        return Err(refused("requesterDeviceId mismatch"));
    }
    if requester_pk != *expected_signing_public_key {
        return Err(refused("requesterSigningPublicKey mismatch"));
    }
    if requester_auth_gen != expected_auth_generation || requester_auth_gen < 1 {
        return Err(refused("requesterAuthGeneration mismatch"));
    }
    let expected_approver_key_id = URL_SAFE_NO_PAD.encode(Sha256::digest(approver_pk));
    if expected_approver_key_id != approver_key_id {
        return Err(refused(
            "approverKeyId does not match approverSigningPublicKey",
        ));
    }
    if issued_at.len() != 24 || !issued_at.ends_with('Z') {
        return Err(refused("invalid issuedAt canonical datetime"));
    }
    let transcript = sibling_leaf_approval_transcript_bytes(
        expected_account_did,
        expected_device_id,
        expected_signing_public_key,
        expected_auth_generation,
        approver_device_id,
        issued_at,
    );
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&approver_pk)
        .map_err(|_| refused("invalid approver Ed25519 public key"))?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&transcript, &sig)
        .map_err(|_| refused("Ed25519 signature verification failed"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{clean_leaf_capabilities, CIPHERSUITE};
    use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
    use openmls::prelude::*;
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_libcrux_crypto::Provider;
    use openmls_traits::OpenMlsProvider;
    use serde_json::json;

    fn make_identity(
        provider: &Provider,
        did: &str,
        dev: &str,
    ) -> (SignatureKeyPair, CredentialWithKey) {
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(format!("{did}#{dev}").into_bytes()).into(),
            signature_key: signer.public().into(),
        };
        (signer, cred)
    }

    fn make_kp(
        provider: &Provider,
        did: &str,
        dev: &str,
    ) -> (SignatureKeyPair, KeyPackage, Vec<u8>) {
        let (signer, cred) = make_identity(provider, did, dev);
        let kp = KeyPackage::builder()
            .leaf_node_capabilities(clean_leaf_capabilities())
            .build(CIPHERSUITE, provider, &signer, cred)
            .unwrap()
            .key_package()
            .clone();
        let kp_ref = kp.hash_ref(provider.crypto()).unwrap().as_slice().to_vec();
        (signer, kp, kp_ref)
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn acf_5ce94929_staged_commit_manifest_1_to_1_and_role_authorization() {
        let cid = "00000000-0000-4000-8000-000000005ce9";
        let alice_p = Provider::new().unwrap();
        let bob_p = Provider::new().unwrap();
        let carol_p = Provider::new().unwrap();
        let dave_p = Provider::new().unwrap();

        let (alice_s, alice_c) = make_identity(&alice_p, "did:plc:alice", "dev-a");
        let (bob_s, bob_kp, _) = make_kp(&bob_p, "did:plc:bob", "dev-b");
        let (_carol_s, carol_kp, _) = make_kp(&carol_p, "did:plc:carol", "dev-c");
        let (_dave_s, dave_kp, dave_kp_ref) = make_kp(&dave_p, "did:plc:dave", "dev-d");

        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .capabilities(clean_leaf_capabilities())
            .use_ratchet_tree_extension(true)
            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut alice_group = MlsGroup::new(&alice_p, &alice_s, &cfg, alice_c).unwrap();
        let (_, welcome_out, _) = alice_group
            .add_members(&alice_p, &alice_s, &[bob_kp, carol_kp])
            .unwrap();
        alice_group.merge_pending_commit(&alice_p).unwrap();

        let welcome_bytes = welcome_out.tls_serialize_detached().unwrap();
        let MlsMessageBodyIn::Welcome(welcome_in) =
            MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
                .unwrap()
                .extract()
        else {
            panic!("expected Welcome");
        };
        let join_cfg = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut bob_group = StagedWelcome::new_from_welcome(&bob_p, &join_cfg, welcome_in, None)
            .unwrap()
            .into_group(&bob_p)
            .unwrap();

        // Bob (member, NOT admin) creates a real OpenMLS Commit removing Carol (leaf 2).
        let carol_idx = bob_group
            .members()
            .find(|m| m.credential.serialized_content() == b"did:plc:carol#dev-c")
            .unwrap()
            .index;
        let (bob_kick_commit, _, _) = bob_group
            .remove_members(&bob_p, &bob_s, &[carol_idx])
            .unwrap();
        let commit_bytes = bob_kick_commit.tls_serialize_detached().unwrap();
        let proto = MlsMessageIn::tls_deserialize_exact(&commit_bytes)
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let processed = alice_group.process_message(&alice_p, proto).unwrap();
        let sender = processed.sender().clone();
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            panic!("expected StagedCommit");
        };
        let (proposals, prior_leaves) =
            extract_staged_commit_proposals(&alice_group, &sender, &staged, alice_p.crypto())
                .unwrap();

        let roster_bob_member = json!({
            "did:plc:alice": { "role": "admin", "status": "active" },
            "did:plc:bob": { "role": "member", "status": "active" },
            "did:plc:carol": { "role": "member", "status": "active" },
        });
        let kick_body = json!({
            "actorDid": "did:plc:bob",
            "actorDeviceId": "dev-b",
            "manifest": {
                "participantChanges": [],
                "leafChanges": [{
                    "$type": "blue.catbird.chat.defs#removeLeaf",
                    "userDid": "did:plc:carol",
                    "deviceId": "dev-c",
                }],
            },
        });

        // 1. Non-admin Bob kicking Carol MUST fail InsufficientPermissions, and without a roster MUST fail RosterUnverified.
        assert!(matches!(
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::CommitTransition,
                entry_seq: 5,
                body: &kick_body,
                proposals: &proposals,
                prior_group_leaves: &prior_leaves,
                stored_roster: None,
                verified_prior_leave: None,
                canonical_body_prior: None,
                batch_leaves: None,
            }),
            Err(CommitAuthError::RosterUnverified { .. })
        ));
        assert!(matches!(
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::CommitTransition,
                entry_seq: 5,
                body: &kick_body,
                proposals: &proposals,
                prior_group_leaves: &prior_leaves,
                stored_roster: Some(&roster_bob_member),
                verified_prior_leave: None,
                canonical_body_prior: None,
                batch_leaves: None,
            }),
            Err(CommitAuthError::InsufficientPermissions(_))
        ));

        // 2. Even if Bob were an admin, smuggling `changeParticipantRole` in Commit manifest MUST fail.
        let roster_bob_admin = json!({
            "did:plc:alice": { "role": "admin", "status": "active" },
            "did:plc:bob": { "role": "admin", "status": "active" },
            "did:plc:carol": { "role": "member", "status": "active" },
        });
        let mut role_escalation_body = kick_body.clone();
        role_escalation_body["manifest"]["participantChanges"] = json!([
            { "$type": "blue.catbird.chat.defs#removeParticipant", "userDid": "did:plc:carol" },
            { "$type": "blue.catbird.chat.defs#changeParticipantRole", "userDid": "did:plc:bob", "role": "admin" }
        ]);
        assert!(
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::CommitTransition,
                entry_seq: 5,
                body: &role_escalation_body,
                proposals: &proposals,
                prior_group_leaves: &prior_leaves,
                stored_roster: Some(&roster_bob_admin),
                verified_prior_leave: None,
                canonical_body_prior: None,
                batch_leaves: None,
            })
            .is_err()
        );

        // 3. Manifest omitting `removeLeaf` while StagedCommit removes Carol MUST fail 1:1 check.
        let mut mismatched_manifest_body = kick_body.clone();
        mismatched_manifest_body["manifest"]["leafChanges"] = json!([]);
        assert!(
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::CommitTransition,
                entry_seq: 5,
                body: &mismatched_manifest_body,
                proposals: &proposals,
                prior_group_leaves: &prior_leaves,
                stored_roster: Some(&roster_bob_admin),
                verified_prior_leave: None,
                canonical_body_prior: None,
                batch_leaves: None,
            })
            .is_err()
        );

        // 4. With Bob as active admin and 1:1 manifest, CommitTransition succeeds.
        assert!(
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::CommitTransition,
                entry_seq: 5,
                body: &kick_body,
                proposals: &proposals,
                prior_group_leaves: &prior_leaves,
                stored_roster: Some(&roster_bob_admin),
                verified_prior_leave: None,
                canonical_body_prior: None,
                batch_leaves: None,
            })
            .is_ok()
        );

        // 4b. CommitTransition carrying removeParticipant in participantChanges MUST fail
        //     (matching mls-ds commit_leave_ops.rs:44 two-step removal contract).
        let mut smuggled_remove_participant = kick_body.clone();
        smuggled_remove_participant["manifest"]["participantChanges"] = json!([{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": "did:plc:carol",
        }]);
        assert!(
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::CommitTransition,
                entry_seq: 5,
                body: &smuggled_remove_participant,
                proposals: &proposals,
                prior_group_leaves: &prior_leaves,
                stored_roster: Some(&roster_bob_admin),
                verified_prior_leave: None,
                canonical_body_prior: None,
                batch_leaves: None,
            })
            .is_err()
        );

        // 5. Non-admin Bob CAN fulfill Carol's LeaveCommitFulfillment ONLY when a prior verified
        //    uncancelled LeaveRequest (`seq < entry_seq`) with matching `prior` exists.
        let prior_coord = json!({"conversationId": cid, "generation": 0, "stateVersion": 1});
        let leave_fulfill_body = json!({
            "actorDid": "did:plc:bob",
            "actorDeviceId": "dev-b",
            "leaveRequestId": "leave-req-1",
            "prior": prior_coord,
            "manifest": smuggled_remove_participant["manifest"],
        });
        assert!(
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::LeaveCommitFulfillment,
                entry_seq: 5,
                body: &leave_fulfill_body,
                proposals: &proposals,
                prior_group_leaves: &prior_leaves,
                stored_roster: Some(&roster_bob_member),
                verified_prior_leave: None,
                canonical_body_prior: Some(&prior_coord),
                batch_leaves: None,
            })
            .is_err()
        );

        let valid_leave_req = VerifiedLeaveRequestRecord {
            conversation_id: cid.into(),
            leave_request_id: "leave-req-1".into(),
            requester_did: "did:plc:carol".into(),
            prior: prior_coord.clone(),
            seq: 4,
            cancelled: false,
            issued_at_ms: None,
        };
        assert!(
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::LeaveCommitFulfillment,
                entry_seq: 5,
                body: &leave_fulfill_body,
                proposals: &proposals,
                prior_group_leaves: &prior_leaves,
                stored_roster: Some(&roster_bob_member),
                verified_prior_leave: Some(&valid_leave_req),
                canonical_body_prior: Some(&prior_coord),
                batch_leaves: None,
            })
            .is_ok()
        );

        // Cancelled or non-prior (`seq >= entry_seq`) LeaveRequest MUST fail.
        let mut cancelled_req = valid_leave_req.clone();
        cancelled_req.cancelled = true;
        assert!(
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::LeaveCommitFulfillment,
                entry_seq: 5,
                body: &leave_fulfill_body,
                proposals: &proposals,
                prior_group_leaves: &prior_leaves,
                stored_roster: Some(&roster_bob_member),
                verified_prior_leave: Some(&cancelled_req),
                canonical_body_prior: Some(&prior_coord),
                batch_leaves: None,
            })
            .is_err()
        );

        // 6. LeafRecoveryFulfillment: must reject sneaking an extra removal of Carol alongside
        //    adding Dave, while allowing a genuine single-DID add of an active member.
        bob_group.clear_pending_commit(bob_p.storage()).unwrap();
        let mixed_bundle = bob_group
            .commit_builder()
            .propose_adds(vec![dave_kp.clone()])
            .propose_removals(vec![carol_idx])
            .load_psks(bob_p.storage())
            .unwrap()
            .build(bob_p.rand(), bob_p.crypto(), &bob_s, |_| true)
            .unwrap()
            .stage_commit(&bob_p)
            .unwrap();
        let mixed_bytes = mixed_bundle.into_commit().tls_serialize_detached().unwrap();
        let mixed_proto = MlsMessageIn::tls_deserialize_exact(&mixed_bytes)
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let mixed_proc = alice_group.process_message(&alice_p, mixed_proto).unwrap();
        let mixed_sender = mixed_proc.sender().clone();
        let ProcessedMessageContent::StagedCommitMessage(mixed_staged) = mixed_proc.into_content()
        else {
            panic!("expected StagedCommit");
        };
        let (mixed_props, _) = extract_staged_commit_proposals(
            &alice_group,
            &mixed_sender,
            &mixed_staged,
            alice_p.crypto(),
        )
        .unwrap();
        let mixed_recovery_body = json!({
            "actorDid": "did:plc:bob",
            "actorDeviceId": "dev-b",
            "recoveryRequestId": "rec-1",
            "manifest": {
                "participantChanges": [],
                "leafChanges": [
                    { "$type": "blue.catbird.chat.defs#removeLeaf", "userDid": "did:plc:carol", "deviceId": "dev-c" },
                    {
                        "$type": "blue.catbird.chat.defs#addLeafByRecovery",
                        "userDid": "did:plc:dave",
                        "deviceId": "dev-d",
                        "recoveryRequestId": "rec-1",
                        "keyPackageRef": { "$bytes": STANDARD.encode(&dave_kp_ref) },
                    }
                ],
                "leafRecoveryRequestId": "rec-1",
                "welcomeBundle": {
                    "deliveries": [{
                        "recipientDid": "did:plc:dave",
                        "recipientDeviceId": "dev-d",
                        "provenance": {
                            "recoveryRequestId": "rec-1",
                            "keyPackageRef": { "$bytes": STANDARD.encode(&dave_kp_ref) },
                        }
                    }]
                }
            }
        });
        let roster_with_dave = json!({
            "did:plc:alice": { "role": "admin", "status": "active" },
            "did:plc:bob": { "role": "member", "status": "active" },
            "did:plc:carol": { "role": "member", "status": "active" },
            "did:plc:dave": { "role": "member", "status": "active" },
        });
        assert!(
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::LeafRecoveryFulfillment,
                entry_seq: 5,
                body: &mixed_recovery_body,
                proposals: &mixed_props,
                prior_group_leaves: &prior_leaves,
                stored_roster: Some(&roster_with_dave),
                verified_prior_leave: None,
                canonical_body_prior: None,
                batch_leaves: None,
            })
            .is_err()
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn acf_95965bf9_service_auth_audience_bounds_and_fail_closed() {
        assert_eq!(DELIVERY_SERVICE_FRAGMENT, "atproto_mls");
        assert_eq!(
            format_ds_service_auth_audience("did:web:chat.catbird.blue").unwrap(),
            "did:web:chat.catbird.blue#atproto_mls"
        );
        assert_eq!(
            format_ds_service_auth_audience("did:web:chat.catbird.blue#other").unwrap(),
            "did:web:chat.catbird.blue#atproto_mls"
        );
        assert_eq!(
            format_ds_service_auth_audience("did:web:mlschat.catbird.blue#catbird_mls").unwrap(),
            "did:web:mlschat.catbird.blue#atproto_mls"
        );
        assert!(format_ds_service_auth_audience("").is_err());

        // Non-2xx, oversized (>16 KiB), empty token, and echoed session bearer all fail closed.
        assert!(parse_service_auth_response(500, br#"{"token":"jwt"}"#, "pds-session").is_err());
        let oversized = format!(
            r#"{{"token":"{}"}}"#,
            "a".repeat(MAX_SERVICE_AUTH_RESPONSE_BYTES + 1)
        );
        assert!(parse_service_auth_response(200, oversized.as_bytes(), "pds-session").is_err());
        assert!(parse_service_auth_response(200, br#"{"token":"   "}"#, "pds-session").is_err());
        assert!(
            parse_service_auth_response(200, br#"{"token":"pds-session"}"#, "pds-session").is_err()
        );
        assert_eq!(
            parse_service_auth_response(200, br#"{"token":"scoped-ds-jwt"}"#, "pds-session")
                .unwrap(),
            "scoped-ds-jwt"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn acf_bb2c3500_and_a07ca74f_json_policy_tighten_and_queue_bounds() {
        // Unicode-escaped `"no\u0042ackup": true` MUST be detected as policy-tightening!
        assert!(frame_tightens_policy(
            r#"{"text":"secret","no\u0042ackup":true}"#
        ));
        assert!(frame_tightens_policy(
            r#"{"messageType":"system","backupPolicy":1,"noBackup":true,"history\u0042ackupChange":false}"#
        ));
        // Ordinary chat text containing lexical substrings MUST NOT false-trigger policy writes.
        assert!(!frame_tightens_policy(
            r#"{"text":"we discussed noBackup and historyBackupChange in chat","backupPolicy":1}"#
        ));
        // Malformed JSON fails closed (`true`).
        assert!(frame_tightens_policy("{not valid json"));

        assert!(
            check_outbound_archive_queue_capacity(MAX_OUTBOUND_ARCHIVE_QUEUE_ITEMS, 0, 10).is_err()
        );
        assert!(
            check_outbound_archive_queue_capacity(0, MAX_OUTBOUND_ARCHIVE_QUEUE_BYTES, 1).is_err()
        );
        assert!(check_outbound_archive_queue_capacity(10, 1024, 512).is_ok());
        assert!(!witness_archive_queue_has_capacity(
            MAX_TOTAL_ARCHIVE_QUEUE_ITEMS,
            0,
            10
        ));
        assert!(witness_archive_queue_has_capacity(
            MAX_OUTBOUND_ARCHIVE_QUEUE_ITEMS,
            1024,
            512
        ));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn acf_d5c49aa0_bare_409_is_never_record_already_exists() {
        assert!(!is_record_already_exists_response(409, b""));
        assert!(!is_record_already_exists_response(
            409,
            br#"{"error":"InvalidSwap"}"#
        ));
        assert!(!is_record_already_exists_response(
            409,
            b"<html>Conflict</html>"
        ));
        assert!(is_record_already_exists_response(
            400,
            br#"{"error":"RecordAlreadyExists"}"#
        ));
        assert!(is_record_already_exists_response(
            409,
            br#"{"error":"RecordAlreadyExists","message":"exists"}"#
        ));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn acf_bfa03f0f_direct_request_acceptance_rejects_missing_or_group_or_wrong_actor() {
        let cid = "00000000-0000-4000-8000-0000000c3399";
        // Missing request row (`None`) MUST fail instead of vacuous `is_some_and` success!
        assert!(validate_synced_direct_request_acceptance_target(
            cid,
            Some("direct"),
            None,
            None,
            Some("did:plc:bob"),
            Some("req-1"),
        )
        .is_err());

        let valid_req = DirectRequestAcceptanceRecordView {
            request_id: "req-1",
            conversation_id: cid,
            recipient_did: "did:plc:bob",
            consent: "outgoingPending",
        };
        // Group conversation kind or group roster MUST fail.
        assert!(validate_synced_direct_request_acceptance_target(
            cid,
            Some("group"),
            None,
            Some(valid_req),
            Some("did:plc:bob"),
            Some("req-1"),
        )
        .is_err());
        let group_roster = json!({
            "did:plc:alice": { "role": "admin", "status": "active" },
            "did:plc:bob": { "role": "member", "status": "active" },
        });
        assert!(validate_synced_direct_request_acceptance_target(
            cid,
            None,
            Some(&group_roster),
            Some(valid_req),
            Some("did:plc:bob"),
            Some("req-1"),
        )
        .is_err());
        // Declined or wrong actor/requestId MUST fail.
        assert!(validate_synced_direct_request_acceptance_target(
            cid,
            Some("direct"),
            None,
            Some(DirectRequestAcceptanceRecordView {
                consent: "declined",
                ..valid_req
            }),
            Some("did:plc:bob"),
            Some("req-1"),
        )
        .is_err());
        assert!(validate_synced_direct_request_acceptance_target(
            cid,
            Some("direct"),
            None,
            Some(valid_req),
            Some("did:plc:mallory"),
            Some("req-1"),
        )
        .is_err());
        // Genuine outgoingPending / incomingPending / pending / accepted direct request succeeds.
        for consent in ["pending", "incomingPending", "outgoingPending", "accepted"] {
            assert!(validate_synced_direct_request_acceptance_target(
                cid,
                Some("direct"),
                None,
                Some(DirectRequestAcceptanceRecordView {
                    consent,
                    ..valid_req
                }),
                Some("did:plc:bob"),
                Some("req-1"),
            )
            .is_ok());
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn acf_cb71d30e_and_314eb14b_retry_after_clamp_and_device_key_cache_ttl() {
        assert_eq!(parse_clamped_retry_after_secs(None), None);
        assert_eq!(parse_clamped_retry_after_secs(Some("0")), None);
        assert_eq!(parse_clamped_retry_after_secs(Some("120")), Some(120));
        assert_eq!(parse_clamped_retry_after_secs(Some("86400")), Some(900));
        assert_eq!(
            parse_clamped_retry_after_secs(Some("99999999999999999999999999999")),
            Some(900)
        );
        assert_eq!(
            compute_clamped_retry_deadline_ms(1_000_000, 999_999),
            1_000_000 + 900_000
        );
        assert_eq!(
            clamp_stored_retry_deadline_ms(1_000_000, i64::MAX),
            (1_000_000 + 900_000, true)
        );
        assert_eq!(
            clamp_stored_retry_deadline_ms(1_000_000, 1_500_000),
            (1_500_000, false)
        );

        assert!(is_pds_device_key_cache_fresh(100_000, 40_001));
        assert!(!is_pds_device_key_cache_fresh(100_000, 40_000));
        assert!(!is_pds_device_key_cache_fresh(100_000, 100_001));

        assert!(is_did_doc_cache_fresh(500_000, 500_000));
        assert!(is_did_doc_cache_fresh(500_000, 200_001));
        assert!(!is_did_doc_cache_fresh(500_000, 200_000));
        assert!(!is_did_doc_cache_fresh(500_000, 500_001));

        assert!(is_declaration_cache_fresh(500_000, 500_000));
        assert!(is_declaration_cache_fresh(500_000, 200_001));
        assert!(!is_declaration_cache_fresh(500_000, 200_000));
        assert!(!is_declaration_cache_fresh(500_000, 500_001));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn allows_and_canonicalizes_static_raster_mimes() {
        assert_eq!(
            validate_raster_image_mime("image/png").unwrap(),
            "image/png"
        );
        assert_eq!(
            validate_raster_image_mime("IMAGE/JPEG").unwrap(),
            "image/jpeg"
        );
        assert_eq!(
            validate_raster_image_mime("  Image/WebP  ").unwrap(),
            "image/webp"
        );
        assert_eq!(
            validate_raster_image_mime("image/gif").unwrap(),
            "image/gif"
        );
        assert_eq!(
            validate_raster_image_mime("image/avif").unwrap(),
            "image/avif"
        );
        assert_eq!(
            validate_raster_image_mime("image/heic").unwrap(),
            "image/heic"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn rejects_active_parameterized_and_malformed_mimes() {
        for bad in [
            "",
            "   ",
            "image/",
            "image/svg+xml",
            "IMAGE/SVG+XML",
            "text/html",
            "application/xhtml+xml",
            "application/javascript",
            "application/octet-stream",
            "image/png; charset=utf-8",
            "image/jpeg;base64",
            "image/png\r\n",
            "image/png\0",
            "\timage/png",
        ] {
            assert!(
                validate_raster_image_mime(bad).is_err(),
                "expected MIME `{bad:?}` to be rejected"
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn metadata_transition_backup_loosening_requires_verified_active_admin() {
        let roster = serde_json::json!({
            "did:plc:admin": { "status": "active", "role": "admin" },
            "did:plc:member": { "status": "active", "role": "member" },
            "did:plc:removed": { "status": "removed", "role": "admin" },
            "did:plc:pending": { "status": "pending", "role": "admin" },
        });
        assert!(metadata_transition_may_loosen_history_backup(
            Some(&roster),
            "did:plc:admin"
        ));
        assert!(!metadata_transition_may_loosen_history_backup(
            Some(&roster),
            "did:plc:member"
        ));
        assert!(!metadata_transition_may_loosen_history_backup(
            Some(&roster),
            "did:plc:removed"
        ));
        assert!(!metadata_transition_may_loosen_history_backup(
            Some(&roster),
            "did:plc:pending"
        ));
        assert!(!metadata_transition_may_loosen_history_backup(
            Some(&roster),
            "did:plc:unknown"
        ));
        assert!(
            !metadata_transition_may_loosen_history_backup(None, "did:plc:admin"),
            "missing stored roster must fail closed even for an admin actor"
        );
        for malformed in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!("not-a-roster"),
            serde_json::json!({ "did:plc:admin": "not-an-entry" }),
            serde_json::json!({ "did:plc:admin": { "status": "active" } }),
            serde_json::json!({ "did:plc:admin": { "role": "admin" } }),
        ] {
            assert!(
                !is_verified_active_admin(Some(&malformed), "did:plc:admin"),
                "malformed roster {malformed} must fail closed"
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn allows_and_canonicalizes_audio_mimes_with_safe_codecs() {
        assert_eq!(validate_audio_mime("audio/webm").unwrap(), "audio/webm");
        assert_eq!(
            validate_audio_mime("AUDIO/WEBM; codecs=opus").unwrap(),
            "audio/webm;codecs=opus"
        );
        assert_eq!(
            validate_audio_mime("  audio/ogg; codecs=\"opus\"  ").unwrap(),
            "audio/ogg;codecs=opus"
        );
        assert_eq!(validate_audio_mime("audio/mpeg").unwrap(), "audio/mpeg");
        assert_eq!(validate_audio_mime("audio/mp4").unwrap(), "audio/mp4");
        assert_eq!(
            validate_audio_mime("audio/mp4; codecs=mp4a.40.2").unwrap(),
            "audio/mp4;codecs=mp4a.40.2"
        );
        assert_eq!(validate_audio_mime("audio/aac").unwrap(), "audio/aac");
        assert_eq!(validate_audio_mime("audio/wav").unwrap(), "audio/wav");
        assert_eq!(validate_audio_mime("audio/flac").unwrap(), "audio/flac");
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn rejects_disallowed_and_control_char_audio_mimes() {
        for bad in [
            "",
            "   ",
            "text/html",
            "image/svg+xml",
            "image/png",
            "application/javascript",
            "application/octet-stream",
            "audio/x-evil",
            "audio/webm\r\n",
            "audio/webm\0",
            "\taudio/webm",
            "audio/webm; charset=utf-8",
            "audio/webm; codecs=evil",
            "audio/webm; codecs=opus; extra=1",
            "audio/wav; codecs=opus",
            "audio/mpeg; codecs=opus",
        ] {
            assert!(
                validate_audio_mime(bad).is_err(),
                "expected audio MIME `{bad:?}` to be rejected"
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn validate_media_attachment_mime_accepts_images_and_audio_only() {
        assert_eq!(
            validate_media_attachment_mime("image/png").unwrap(),
            "image/png"
        );
        assert_eq!(
            validate_media_attachment_mime("audio/webm; codecs=opus").unwrap(),
            "audio/webm;codecs=opus"
        );
        for bad in [
            "",
            "text/html",
            "image/svg+xml",
            "application/javascript",
            "application/octet-stream",
            "audio/webm\r\n",
        ] {
            assert!(
                validate_media_attachment_mime(bad).is_err(),
                "expected attachment MIME `{bad:?}` to be rejected"
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn sanitize_inbound_media_embed_neutralizes_unsafe_uris_and_mimes() {
        // Valid Space locator and allowlisted MIME stays untouched (Borrowed)
        let valid_img = serde_json::json!({
            "version": 1,
            "messageType": "text",
            "embed": {
                "type": "image",
                "data": {
                    "blob_id": "at://did:web:chat.catbird.blue/space/blue.catbird.partridge.conversation/r1|did:plc:alice|bafy1",
                    "content_type": "image/png"
                }
            }
        })
        .to_string();
        let out_valid = sanitize_inbound_media_embed_json(&valid_img);
        assert!(matches!(out_valid, std::borrow::Cow::Borrowed(_)));

        // Malicious data: blob_id and text/html MIME in audio embed are neutralized
        let crafted_audio = serde_json::json!({
            "version": 1,
            "messageType": "text",
            "embed": {
                "type": "audio",
                "data": {
                    "blob_id": "data:text/html,<script>alert(1)</script>",
                    "content_type": "text/html"
                }
            }
        })
        .to_string();
        let out_audio = sanitize_inbound_media_embed_json(&crafted_audio);
        let parsed_audio: serde_json::Value = serde_json::from_str(&out_audio).unwrap();
        assert_eq!(parsed_audio["embed"]["data"]["blob_id"], "");
        assert_eq!(parsed_audio["embed"]["data"]["content_type"], "audio/mp4");

        // Malicious blob: blob_id and image/svg+xml MIME in image embed are neutralized
        let crafted_img = serde_json::json!({
            "version": 1,
            "messageType": "text",
            "embed": {
                "type": "image",
                "data": {
                    "blob_id": "blob:https://catmos.catbird.blue/evil",
                    "content_type": "image/svg+xml"
                }
            }
        })
        .to_string();
        let out_img = sanitize_inbound_media_embed_json(&crafted_img);
        let parsed_img: serde_json::Value = serde_json::from_str(&out_img).unwrap();
        assert_eq!(parsed_img["embed"]["data"]["blob_id"], "");
        assert_eq!(parsed_img["embed"]["data"]["content_type"], "image/jpeg");

        // Safe locators vs unsafe schemes
        assert!(is_safe_attachment_blob_id(
            "at:space/did:web:chat.catbird.blue/blue.catbird.partridge.conversation/r1|did:plc:a|bafy1"
        ));
        assert!(is_safe_attachment_blob_id("demo:voice-blob-1"));
        assert!(is_safe_attachment_blob_id("bafyreiabc123"));
        for bad in [
            "",
            "data:text/html,hi",
            "DATA:image/png;base64,AA==",
            "blob:https://example.com/1",
            "http://evil.example/a.png",
            "https://evil.example/a.png",
            "javascript:alert(1)",
            "//evil.example/a.png",
            "at://bad\r\nline",
        ] {
            assert!(
                !is_safe_attachment_blob_id(bad),
                "expected blob_id `{bad:?}` to be rejected"
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn extract_top_level_json_field_raw_preserves_key_order_and_handles_escapes() {
        let raw = r#"{
            "nested": { "wire_frames": "shadowed" },
            "wire_frames": [
                { "z_last": "a\"b\\c]}", "a_first": 1, "m_mid": [true, null, {"k": "v"}] }
            ],
            "other": 42
        }"#;
        let slice = extract_top_level_json_field_raw(raw, "wire_frames").unwrap();
        assert!(slice.starts_with('['));
        assert!(slice.ends_with(']'));
        // Exact raw key ordering must be preserved (z_last before a_first).
        assert!(slice.find("\"z_last\"").unwrap() < slice.find("\"a_first\"").unwrap());

        // Unicode-escaped top-level key matches decoded field name.
        let escaped = r#"{"wire\u005fframes": [{"b": 2, "a": 1}]}"#;
        assert_eq!(
            extract_top_level_json_field_raw(escaped, "wire_frames").unwrap(),
            r#"[{"b": 2, "a": 1}]"#
        );

        assert!(extract_top_level_json_field_raw(raw, "missing").is_err());
        assert!(extract_top_level_json_field_raw("[]", "wire_frames").is_err());
        assert!(extract_top_level_json_field_raw("{}", "wire_frames").is_err());

        assert_eq!(
            extract_first_json_array_element_raw(r#"[{"rkey":"k1","v":[1,2]},{"rkey":"k2"}]"#)
                .unwrap(),
            r#"{"rkey":"k1","v":[1,2]}"#
        );
        assert!(extract_first_json_array_element_raw("[]").is_err());
        assert!(extract_first_json_array_element_raw("{}").is_err());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn parse_authorized_device_keys_json_handles_wasm_and_desktop_shapes() {
        let key_a = vec![0x11u8; 32];
        let key_b = vec![0x22u8; 32];
        let key_c = vec![0x33u8; 32];
        let raw = serde_json::json!([
            {
                "did": "did:plc:alice",
                "deviceId": "dev-wasm-b64",
                "signaturePublicKey": STANDARD.encode(&key_a),
            },
            {
                "device_id": "dev-desktop-arr",
                "signature_public_key": key_b,
            },
            {
                "deviceId": "dev-bytes-obj",
                "signaturePublicKey": { "$bytes": STANDARD.encode(&key_c) },
            },
            {
                "deviceId": "dev-short-key",
                "signaturePublicKey": STANDARD.encode([0x44u8; 16]),
            },
            {
                "deviceId": "",
                "signaturePublicKey": STANDARD.encode([0x55u8; 32]),
            },
        ])
        .to_string();

        let parsed = parse_authorized_device_keys_json(&raw);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed.get("dev-wasm-b64"), Some(&key_a));
        assert_eq!(parsed.get("dev-desktop-arr"), Some(&key_b));
        assert_eq!(parsed.get("dev-bytes-obj"), Some(&key_c));
        assert!(parse_authorized_device_keys_json("not-json").is_empty());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn moderator_role_is_for_channels_and_keeps_an_admin() {
        let roster = json!({
            "did:plc:alice": { "status": "active", "role": "admin" },
            "did:plc:bob": { "status": "active", "role": "member" },
        });
        let check = |kind, target| {
            validate_role_transition_request(
                Some(kind),
                Some(&roster),
                "did:plc:alice",
                target,
                "moderator",
            )
        };
        assert_eq!(check("channel", "did:plc:bob"), Ok(()));
        assert_eq!(
            check("group", "did:plc:bob"),
            Err(RoleTransitionPolicyError::InvalidRole("moderator".into()))
        );
        assert_eq!(
            check("channel", "did:plc:alice"),
            Err(RoleTransitionPolicyError::LastAdminRequired)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn role_transition_policy_enforces_group_admin_active_target_and_last_admin() {
        let single_admin_roster = json!({
            "did:plc:alice": { "status": "active", "role": "admin" },
            "did:plc:bob": { "status": "active", "role": "member" },
            "did:plc:carol": { "status": "pending", "role": "member" },
        });
        let multi_admin_roster = json!({
            "did:plc:alice": { "status": "active", "role": "admin" },
            "did:plc:bob": { "status": "active", "role": "admin" },
            "did:plc:carol": { "status": "active", "role": "member" },
        });

        // Direct conversations always reject role mutations.
        assert_eq!(
            validate_role_transition_request(
                Some("direct"),
                Some(&single_admin_roster),
                "did:plc:alice",
                "did:plc:bob",
                "admin",
            ),
            Err(RoleTransitionPolicyError::DirectConversationForbidden)
        );

        // Missing roster fails closed.
        assert_eq!(
            validate_role_transition_request(
                Some("group"),
                None,
                "did:plc:alice",
                "did:plc:bob",
                "admin",
            ),
            Err(RoleTransitionPolicyError::RosterUnverified)
        );

        // Non-admin caller cannot promote.
        assert_eq!(
            validate_role_transition_request(
                Some("group"),
                Some(&single_admin_roster),
                "did:plc:bob",
                "did:plc:bob",
                "admin",
            ),
            Err(RoleTransitionPolicyError::NotActiveAdmin)
        );

        // Pending target cannot be promoted.
        assert_eq!(
            validate_role_transition_request(
                Some("group"),
                Some(&single_admin_roster),
                "did:plc:alice",
                "did:plc:carol",
                "admin",
            ),
            Err(RoleTransitionPolicyError::TargetNotActive)
        );

        // Unknown target rejected.
        assert_eq!(
            validate_role_transition_request(
                Some("group"),
                Some(&single_admin_roster),
                "did:plc:alice",
                "did:plc:outsider",
                "admin",
            ),
            Err(RoleTransitionPolicyError::TargetNotParticipant)
        );

        // Sole active admin cannot be demoted.
        assert_eq!(
            validate_role_transition_request(
                Some("group"),
                Some(&single_admin_roster),
                "did:plc:alice",
                "did:plc:alice",
                "member",
            ),
            Err(RoleTransitionPolicyError::LastAdminRequired)
        );

        // Active admin can promote active member.
        assert_eq!(
            validate_role_transition_request(
                Some("group"),
                Some(&single_admin_roster),
                "did:plc:alice",
                "did:plc:bob",
                "admin",
            ),
            Ok(())
        );

        // Active admin can demote peer (or self) when another active admin remains.
        assert_eq!(
            validate_role_transition_request(
                Some("group"),
                Some(&multi_admin_roster),
                "did:plc:alice",
                "did:plc:bob",
                "member",
            ),
            Ok(())
        );
        assert_eq!(
            validate_role_transition_request(
                Some("group"),
                Some(&multi_admin_roster),
                "did:plc:alice",
                "did:plc:alice",
                "member",
            ),
            Ok(())
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn host_filtering_allows_public_and_rejects_local_or_private_hosts() {
        for good in [
            "chat.catbird.blue",
            "bsky.social",
            "1.1.1.1",
            "8.8.8.8",
            "2001:4860:4860::8888",
            "[2001:4860:4860::8888]",
        ] {
            assert!(
                is_safe_public_host(good),
                "expected public host `{good}` to be accepted"
            );
        }
        for bad in [
            "",
            "   ",
            "localhost",
            "LOCALHOST",
            "localhost.",
            "api.localhost",
            "printer.local",
            "ds.internal",
            "hidden.onion",
            "127.0.0.1",
            "127.255.255.254",
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "[::1]",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1",
            "bad host",
            "evil.com/path",
        ] {
            assert!(
                !is_safe_public_host(bad),
                "expected unsafe host `{bad}` to be rejected"
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn change_participant_role_policy_body_uses_policy_domain_and_increments_state_version() {
        let prior = json!({
            "conversationId": "00000000-0000-4000-8000-0000000000aa",
            "generation": 1,
            "stateVersion": 4,
            "groupId": { "$bytes": "AQID" },
            "epoch": 2,
            "groupContextHash": { "$bytes": "BAUG" },
            "confirmationTag": { "$bytes": "BwgJ" },
            "lifecycle": "active",
        });

        let (body, next) = build_change_participant_role_policy_body(
            "11111111-1111-4111-8111-111111111111",
            "did:plc:alice",
            "22222222-2222-4222-8222-222222222222",
            "kid-alice",
            1,
            &prior,
            "did:plc:bob",
            "admin",
            "2026-12-28T00:00:00.000Z",
        )
        .expect("valid policy body");

        assert_eq!(
            body["$type"].as_str(),
            Some("blue.catbird.chat.defs#policyTransitionBody")
        );
        assert_eq!(
            body["signatureDomain"].as_str(),
            Some("CATBIRD-CHAT-POLICY\0")
        );
        assert_eq!(body["prior"]["stateVersion"].as_i64(), Some(4));
        assert_eq!(body["next"]["stateVersion"].as_i64(), Some(5));
        assert_eq!(next["stateVersion"].as_i64(), Some(5));
        assert_eq!(body["next"]["epoch"], prior["epoch"]);
        assert_eq!(body["next"]["groupContextHash"], prior["groupContextHash"]);
        assert_eq!(body["next"]["confirmationTag"], prior["confirmationTag"]);
        assert_eq!(
            body["participantChanges"],
            json!([{
                "$type": "blue.catbird.chat.defs#changeParticipantRole",
                "userDid": "did:plc:bob",
                "role": "admin",
            }])
        );

        // Sign the canonical DAG-CBOR bytes with Ed25519 under CATBIRD-CHAT-POLICY\0 and verify.
        use ed25519_dalek::{Signer, SigningKey, Verifier};
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let cbor = serde_ipld_dagcbor::to_vec(&body).expect("dag-cbor encode");
        let mut signing_input = b"CATBIRD-CHAT-POLICY\0".to_vec();
        signing_input.extend_from_slice(&cbor);
        let sig = signing_key.sign(&signing_input);
        signing_key
            .verifying_key()
            .verify(&signing_input, &sig)
            .expect("Ed25519 signature under CATBIRD-CHAT-POLICY\\0 must verify");
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn endpoint_normalization_and_matching_handles_default_https_port() {
        assert_eq!(
            normalize_endpoint("https://chat.catbird.blue:443"),
            "https://chat.catbird.blue"
        );
        assert_eq!(
            normalize_endpoint("https://chat.catbird.blue:443/xrpc/blue.catbird.chat.getDevices"),
            "https://chat.catbird.blue/xrpc/blue.catbird.chat.getDevices"
        );
        assert_eq!(
            normalize_endpoint("https://chat.catbird.blue:443?a=1"),
            "https://chat.catbird.blue?a=1"
        );
        assert_eq!(
            normalize_endpoint("https://chat.catbird.blue:8443/xrpc/test"),
            "https://chat.catbird.blue:8443/xrpc/test"
        );
        assert!(endpoints_match(
            "https://chat.catbird.blue:443/xrpc/com.atproto.sync.getRecord?did=did%3Aplc%3Aalice",
            "https://chat.catbird.blue/xrpc/com.atproto.sync.getRecord?did=did%3Aplc%3Aalice"
        ));
        assert!(!endpoints_match(
            "https://evil.example/xrpc/com.atproto.sync.getRecord",
            "https://chat.catbird.blue/xrpc/com.atproto.sync.getRecord"
        ));
        assert!(!endpoints_match(
            "https://chat.catbird.blue:8443/xrpc/test",
            "https://chat.catbird.blue/xrpc/test"
        ));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn validate_https_endpoint_enforces_scheme_host_and_syntax() {
        assert_eq!(
            validate_https_endpoint("https://chat.catbird.blue/").unwrap(),
            "https://chat.catbird.blue"
        );
        assert_eq!(
            validate_https_endpoint("  https://chat.catbird.blue:443/  ").unwrap(),
            "https://chat.catbird.blue"
        );
        assert_eq!(
            validate_https_endpoint("https://chat.catbird.blue:8443/sub/").unwrap(),
            "https://chat.catbird.blue:8443/sub"
        );

        for bad in [
            "",
            "   ",
            "http://chat.catbird.blue",
            "ftp://chat.catbird.blue",
            "javascript:alert(1)",
            "https://localhost",
            "https://sub.localhost/xrpc",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://192.168.1.1",
            "https://169.254.169.254",
            "https://[::1]",
            "https://2130706433",
            "https://user:pass@chat.catbird.blue",
            "https://user@chat.catbird.blue",
            "https://chat.catbird.blue?foo=bar",
            "https://chat.catbird.blue#frag",
            "https://chat.catbird.blue:0",
            "https://chat.catbird.blue\\evil",
            "https://chat.catbird.blue\r\n",
        ] {
            assert!(
                validate_https_endpoint(bad).is_err(),
                "expected invalid endpoint `{bad}` to be rejected"
            );
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn decide_local_leave_action_gates_close_and_leave_on_verified_local_state() {
        let active_coords = json!({
            "conversationId": "00000000-0000-4000-8000-000000000101",
            "generation": 1,
            "stateVersion": 2,
            "epoch": 1,
            "lifecycle": "active",
        });
        let superseded_coords = json!({
            "conversationId": "00000000-0000-4000-8000-000000000101",
            "generation": 1,
            "stateVersion": 3,
            "epoch": 1,
            "lifecycle": "superseded",
        });
        let multi_member_sole_admin = json!({
            "did:plc:alice": { "status": "active", "role": "admin" },
            "did:plc:bob": { "status": "active", "role": "member" },
        });
        let multi_member_two_admins = json!({
            "did:plc:alice": { "status": "active", "role": "admin" },
            "did:plc:bob": { "status": "active", "role": "admin" },
        });
        let solo_admin_group = json!({
            "did:plc:alice": { "status": "active", "role": "admin" },
            "did:plc:bob": { "status": "removed", "role": "member" },
        });
        let direct_roster = json!({
            "did:plc:alice": { "status": "active", "role": "member" },
            "did:plc:bob": { "status": "active", "role": "member" },
        });

        // Locally closed or locally superseded -> AlreadyClosed
        assert_eq!(
            decide_local_leave_action(true, None, None, None, "did:plc:alice", 1),
            Ok(LocalLeaveAction::AlreadyClosed)
        );
        assert_eq!(
            decide_local_leave_action(
                false,
                Some("group"),
                Some(&superseded_coords),
                Some(&multi_member_two_admins),
                "did:plc:alice",
                1
            ),
            Ok(LocalLeaveAction::AlreadyClosed)
        );

        // Missing verified local state -> MissingVerifiedState (never closes)
        assert!(matches!(
            decide_local_leave_action(
                false,
                None,
                Some(&active_coords),
                Some(&direct_roster),
                "did:plc:alice",
                1
            ),
            Err(LocalLeaveDecisionError::MissingVerifiedState(_))
        ));
        assert!(matches!(
            decide_local_leave_action(
                false,
                Some("group"),
                Some(&active_coords),
                None,
                "did:plc:alice",
                1
            ),
            Err(LocalLeaveDecisionError::MissingVerifiedState(_))
        ));
        assert!(matches!(
            decide_local_leave_action(
                false,
                Some("group"),
                None,
                Some(&multi_member_two_admins),
                "did:plc:alice",
                1
            ),
            Err(LocalLeaveDecisionError::MissingVerifiedState(_))
        ));

        // Multi-member group sole admin -> LastAdminCannotLeave
        assert_eq!(
            decide_local_leave_action(
                false,
                Some("group"),
                Some(&active_coords),
                Some(&multi_member_sole_admin),
                "did:plc:alice",
                1
            ),
            Err(LocalLeaveDecisionError::LastAdminCannotLeave)
        );

        // Multi-member group with another admin & 1 leaf -> DurableLeaveRequest
        assert_eq!(
            decide_local_leave_action(
                false,
                Some("group"),
                Some(&active_coords),
                Some(&multi_member_two_admins),
                "did:plc:alice",
                1
            ),
            Ok(LocalLeaveAction::DurableLeaveRequest)
        );

        // Multi-member group with 0 own leaves -> ZeroLeafLeave
        assert_eq!(
            decide_local_leave_action(
                false,
                Some("group"),
                Some(&active_coords),
                Some(&multi_member_two_admins),
                "did:plc:alice",
                0
            ),
            Ok(LocalLeaveAction::ZeroLeafLeave)
        );

        // Solo admin in 1-active-member group -> CloseConversation
        assert_eq!(
            decide_local_leave_action(
                false,
                Some("group"),
                Some(&active_coords),
                Some(&solo_admin_group),
                "did:plc:alice",
                1
            ),
            Ok(LocalLeaveAction::CloseConversation {
                conversation_kind: "group".into()
            })
        );

        // Direct conversation -> CloseConversation
        assert_eq!(
            decide_local_leave_action(
                false,
                Some("direct"),
                Some(&active_coords),
                Some(&direct_roster),
                "did:plc:alice",
                1
            ),
            Ok(LocalLeaveAction::CloseConversation {
                conversation_kind: "direct".into()
            })
        );

        // Not active in verified roster -> NotActiveParticipant (never closes)
        assert_eq!(
            decide_local_leave_action(
                false,
                Some("group"),
                Some(&active_coords),
                Some(&solo_admin_group),
                "did:plc:bob",
                0
            ),
            Err(LocalLeaveDecisionError::NotActiveParticipant)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn nested_serde_json_raw_value_payload_fails_gracefully_without_stack_overflow() {
        // RUSTSEC-2026-0650 / RUSTSEC-2026-0649 regression: deeply nested
        // `$serde_json::private::RawValue` objects must hit recursion limit and return Err
        // cleanly instead of overflowing the stack.
        let depth = 512;
        let mut payload = String::with_capacity(depth * 40);
        for _ in 0..depth {
            payload.push_str(r#"{"$serde_json::private::RawValue":"#);
        }
        payload.push_str("null");
        for _ in 0..depth {
            payload.push('}');
        }

        assert!(
            serde_json::from_slice::<Value>(payload.as_bytes()).is_err(),
            "deeply nested $serde_json::private::RawValue must be rejected by recursion limit"
        );
        // Service-auth response parser (within 16 KiB) and policy classifier both fail closed.
        let bounded_depth = 300;
        let mut bounded = String::with_capacity(bounded_depth * 40);
        for _ in 0..bounded_depth {
            bounded.push_str(r#"{"$serde_json::private::RawValue":"#);
        }
        bounded.push_str("null");
        for _ in 0..bounded_depth {
            bounded.push('}');
        }
        assert!(bounded.len() <= MAX_SERVICE_AUTH_RESPONSE_BYTES);
        assert!(parse_service_auth_response(200, bounded.as_bytes(), "sess").is_err());
        assert!(frame_tightens_policy(&bounded));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn validate_outbound_leave_fulfillment_requires_verified_uncancelled_record_and_local_state() {
        let cid = "00000000-0000-4000-8000-000000000202";
        let req_id = "00000000-0000-4000-8000-000000000909";
        let coords = json!({
            "conversationId": cid,
            "generation": 1,
            "stateVersion": 2,
            "epoch": 1,
            "lifecycle": "active",
        });
        let stale_coords = json!({
            "conversationId": cid,
            "generation": 1,
            "stateVersion": 1,
            "epoch": 1,
            "lifecycle": "active",
        });
        let roster = json!({
            "did:plc:alice": { "status": "active", "role": "admin" },
            "did:plc:bob": { "status": "active", "role": "member" },
        });
        let valid_record = VerifiedLeaveRequestRecord {
            conversation_id: cid.into(),
            leave_request_id: req_id.into(),
            requester_did: "did:plc:bob".into(),
            prior: coords.clone(),
            seq: 5,
            cancelled: false,
            issued_at_ms: None,
        };

        // Valid verified uncancelled record in a group passes.
        assert!(
            validate_outbound_leave_fulfillment_with(&OutboundLeaveFulfillmentCheck {
                cid,
                local_conversation_kind: Some("group"),
                local_coords: Some(&coords),
                stored_roster: Some(&roster),
                own_did: "did:plc:alice",
                requester_did: "did:plc:bob",
                leave_request_id: req_id,
                verified_record: Some(&valid_record),
                canonical_record_prior: Some(&coords),
            })
            .is_ok()
        );

        // Missing verified record rejects.
        assert!(
            validate_outbound_leave_fulfillment_with(&OutboundLeaveFulfillmentCheck {
                cid,
                local_conversation_kind: Some("group"),
                local_coords: Some(&coords),
                stored_roster: Some(&roster),
                own_did: "did:plc:alice",
                requester_did: "did:plc:bob",
                leave_request_id: req_id,
                verified_record: None,
                canonical_record_prior: None,
            })
            .is_err()
        );

        // Cancelled record rejects.
        let mut cancelled = valid_record.clone();
        cancelled.cancelled = true;
        assert!(
            validate_outbound_leave_fulfillment_with(&OutboundLeaveFulfillmentCheck {
                cid,
                local_conversation_kind: Some("group"),
                local_coords: Some(&coords),
                stored_roster: Some(&roster),
                own_did: "did:plc:alice",
                requester_did: "did:plc:bob",
                leave_request_id: req_id,
                verified_record: Some(&cancelled),
                canonical_record_prior: Some(&coords),
            })
            .is_err()
        );

        // Mismatched coordinate rejects.
        assert!(
            validate_outbound_leave_fulfillment_with(&OutboundLeaveFulfillmentCheck {
                cid,
                local_conversation_kind: Some("group"),
                local_coords: Some(&coords),
                stored_roster: Some(&roster),
                own_did: "did:plc:alice",
                requester_did: "did:plc:bob",
                leave_request_id: req_id,
                verified_record: Some(&valid_record),
                canonical_record_prior: Some(&stale_coords),
            })
            .is_err()
        );

        // Non-group conversation kind rejects.
        assert!(
            validate_outbound_leave_fulfillment_with(&OutboundLeaveFulfillmentCheck {
                cid,
                local_conversation_kind: Some("direct"),
                local_coords: Some(&coords),
                stored_roster: Some(&roster),
                own_did: "did:plc:alice",
                requester_did: "did:plc:bob",
                leave_request_id: req_id,
                verified_record: Some(&valid_record),
                canonical_record_prior: Some(&coords),
            })
            .is_err()
        );

        // Sole active admin requester rejects.
        let bob_sole_admin = json!({
            "did:plc:alice": { "status": "active", "role": "member" },
            "did:plc:bob": { "status": "active", "role": "admin" },
        });
        assert!(
            validate_outbound_leave_fulfillment_with(&OutboundLeaveFulfillmentCheck {
                cid,
                local_conversation_kind: Some("group"),
                local_coords: Some(&coords),
                stored_roster: Some(&bob_sole_admin),
                own_did: "did:plc:alice",
                requester_did: "did:plc:bob",
                leave_request_id: req_id,
                verified_record: Some(&valid_record),
                canonical_record_prior: Some(&coords),
            })
            .is_err()
        );

        // Pending leave match helper rejects cancelled or wrong requester/coordinate.
        assert!(matches_verified_own_pending_leave(
            &valid_record,
            cid,
            req_id,
            "did:plc:bob",
            &coords,
            &coords,
        ));
        assert!(!matches_verified_own_pending_leave(
            &cancelled,
            cid,
            req_id,
            "did:plc:bob",
            &coords,
            &coords,
        ));
        assert!(!matches_verified_own_pending_leave(
            &valid_record,
            cid,
            req_id,
            "did:plc:alice",
            &coords,
            &coords,
        ));
        assert!(!matches_verified_own_pending_leave(
            &valid_record,
            cid,
            req_id,
            "did:plc:bob",
            &stale_coords,
            &coords,
        ));
    }

    #[test]
    fn verify_own_sibling_leaf_approval_proof_enforces_identity_structure_and_signature() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use sha2::{Digest as _, Sha256};

        let approver_sk = SigningKey::from_bytes(&[0x11; 32]);
        let approver_pk = approver_sk.verifying_key().to_bytes();
        let requester_sk = SigningKey::from_bytes(&[0x22; 32]);
        let requester_pk = requester_sk.verifying_key().to_bytes();

        let did = "did:plc:alice0000000000000000001";
        let approver_dev = "11111111-1111-4111-8111-111111111111";
        let requester_dev = "22222222-2222-4222-8222-222222222222";
        let auth_gen = 3_i64;
        let issued_at = "2026-12-29T12:00:00.000Z";

        let make_proof = |sign_did: &str,
                          req_dev: &str,
                          req_pk: &[u8; 32],
                          req_gen: i64,
                          app_sk: &SigningKey,
                          app_dev: &str| {
            let app_pk = app_sk.verifying_key().to_bytes();
            let transcript = sibling_leaf_approval_transcript_bytes(
                sign_did, req_dev, req_pk, req_gen, app_dev, issued_at,
            );
            let sig = app_sk.sign(&transcript).to_bytes();
            serde_json::json!({
                "$type": "blue.catbird.chat.defs#siblingLeafApproval",
                "approverDeviceId": app_dev,
                "approverKeyId": URL_SAFE_NO_PAD.encode(Sha256::digest(app_pk)),
                "approverSigningPublicKey": { "$bytes": STANDARD.encode(app_pk) },
                "requesterDeviceId": req_dev,
                "requesterSigningPublicKey": { "$bytes": STANDARD.encode(req_pk) },
                "requesterAuthGeneration": req_gen,
                "issuedAt": issued_at,
                "signature": { "$bytes": STANDARD.encode(sig) },
            })
        };

        let valid = make_proof(
            did,
            requester_dev,
            &requester_pk,
            auth_gen,
            &approver_sk,
            approver_dev,
        );
        assert!(verify_own_sibling_leaf_approval_proof(
            &valid,
            did,
            requester_dev,
            &requester_pk,
            auth_gen,
        )
        .is_ok());

        // Tampered signature rejected.
        let mut tampered_sig = valid.clone();
        let mut bad_sig_bytes =
            decode_lexicon_bytes_value(&valid["signature"], "signature").unwrap();
        bad_sig_bytes[0] ^= 0xff;
        tampered_sig["signature"] =
            serde_json::json!({ "$bytes": STANDARD.encode(&bad_sig_bytes) });
        assert!(verify_own_sibling_leaf_approval_proof(
            &tampered_sig,
            did,
            requester_dev,
            &requester_pk,
            auth_gen,
        )
        .is_err());

        // Wrong DID (signed for another account) rejected.
        let wrong_did = make_proof(
            "did:plc:bob000000000000000000002",
            requester_dev,
            &requester_pk,
            auth_gen,
            &approver_sk,
            approver_dev,
        );
        assert!(verify_own_sibling_leaf_approval_proof(
            &wrong_did,
            did,
            requester_dev,
            &requester_pk,
            auth_gen,
        )
        .is_err());

        // Wrong requester device ID rejected.
        assert!(verify_own_sibling_leaf_approval_proof(
            &valid,
            did,
            "33333333-3333-4333-8333-333333333333",
            &requester_pk,
            auth_gen,
        )
        .is_err());

        // Wrong requester signing key rejected.
        let other_pk = [0x99; 32];
        assert!(verify_own_sibling_leaf_approval_proof(
            &valid,
            did,
            requester_dev,
            &other_pk,
            auth_gen,
        )
        .is_err());

        // Wrong auth_generation rejected.
        assert!(verify_own_sibling_leaf_approval_proof(
            &valid,
            did,
            requester_dev,
            &requester_pk,
            auth_gen + 1,
        )
        .is_err());

        // Self-signed (approver key == requester key) rejected even with distinct device ID.
        let self_key = make_proof(
            did,
            requester_dev,
            &requester_pk,
            auth_gen,
            &requester_sk,
            approver_dev,
        );
        assert!(verify_own_sibling_leaf_approval_proof(
            &self_key,
            did,
            requester_dev,
            &requester_pk,
            auth_gen,
        )
        .is_err());

        // Extra field rejected.
        let mut extra_field = valid.clone();
        extra_field["extra"] = serde_json::json!(true);
        assert!(verify_own_sibling_leaf_approval_proof(
            &extra_field,
            did,
            requester_dev,
            &requester_pk,
            auth_gen,
        )
        .is_err());

        // Ensure approver_pk variable is used (sanity check).
        assert_eq!(approver_pk.len(), 32);
    }

    #[test]
    fn batch_membership_fulfillment_policy_validates_adds_deliveries_and_moderator_guards() {
        let cid = "550e8400-e29b-41d4-a716-446655440099";
        let roster = json!({
            "did:plc:admin": { "status": "active", "role": "admin" },
            "did:plc:mod": { "status": "active", "role": "moderator" },
            "did:plc:bob": { "status": "active", "role": "member" },
            "did:plc:carol": { "status": "active", "role": "member" },
        });
        let prior_leaves = vec![
            ("did:plc:admin".to_string(), "dev-a".to_string()),
            ("did:plc:mod".to_string(), "dev-m".to_string()),
            ("did:plc:bob".to_string(), "dev-b1".to_string()),
        ];

        // 1. Valid multi-recipient batch fulfillment with matching welcomeBundle.deliveries passes.
        let kp1 = vec![0x11u8; 32];
        let kp2 = vec![0x22u8; 32];
        let valid_batch_body = json!({
            "actorDid": "did:plc:admin",
            "actorDeviceId": "dev-a",
            "manifest": {
                "participantChanges": [],
                "recoveryRequestIds": ["req-1", "req-2"],
                "leafChanges": [
                    {
                        "$type": "blue.catbird.chat.defs#addLeafByRecovery",
                        "userDid": "did:plc:bob",
                        "deviceId": "dev-b2",
                        "recoveryRequestId": "req-1",
                        "keyPackageRef": { "$bytes": STANDARD.encode(&kp1) },
                    },
                    {
                        "$type": "blue.catbird.chat.defs#addLeafByRecovery",
                        "userDid": "did:plc:carol",
                        "deviceId": "dev-c1",
                        "recoveryRequestId": "req-2",
                        "keyPackageRef": { "$bytes": STANDARD.encode(&kp2) },
                    },
                ],
                "welcomeBundle": {
                    "deliveries": [
                        {
                            "recipientDid": "did:plc:bob",
                            "recipientDeviceId": "dev-b2",
                            "recoveryRequestId": "req-1",
                            "keyPackageRef": { "$bytes": STANDARD.encode(&kp1) },
                        },
                        {
                            "recipientDid": "did:plc:carol",
                            "recipientDeviceId": "dev-c1",
                            "recoveryRequestId": "req-2",
                            "keyPackageRef": { "$bytes": STANDARD.encode(&kp2) },
                        },
                    ]
                }
            }
        });
        let valid_proposals = StagedProposalSummary {
            adds: vec![
                ("did:plc:bob".into(), "dev-b2".into(), kp1.clone()),
                ("did:plc:carol".into(), "dev-c1".into(), kp2.clone()),
            ],
            removes: vec![],
        };
        assert!(verify_commit_manifest_and_authorization(
            cid,
            CommitKindPolicy::BatchMembershipFulfillment,
            10,
            &valid_batch_body,
            &valid_proposals,
            &prior_leaves,
            Some(&roster),
            None,
            None,
        )
        .is_ok());

        // 2. Moderator attempting to remove an admin's dormant leaf is rejected.
        let mod_removes_admin = json!({
            "actorDid": "did:plc:mod",
            "actorDeviceId": "dev-m",
            "manifest": {
                "participantChanges": [],
                "leafChanges": [{
                    "$type": "blue.catbird.chat.defs#removeLeaf",
                    "userDid": "did:plc:admin",
                    "deviceId": "dev-a",
                }]
            }
        });
        let mod_rem_proposals = StagedProposalSummary {
            adds: vec![],
            removes: vec![("did:plc:admin".into(), "dev-a".into())],
        };
        assert!(matches!(
            verify_commit_manifest_and_authorization(
                cid,
                CommitKindPolicy::BatchMembershipFulfillment,
                11,
                &mod_removes_admin,
                &mod_rem_proposals,
                &prior_leaves,
                Some(&roster),
                None,
                None,
            ),
            Err(CommitAuthError::InsufficientPermissions(_))
        ));

        // 3. Moderator removing a regular member's dormant leaf passes.
        let mod_removes_bob = json!({
            "actorDid": "did:plc:mod",
            "actorDeviceId": "dev-m",
            "manifest": {
                "participantChanges": [],
                "leafChanges": [{
                    "$type": "blue.catbird.chat.defs#removeLeaf",
                    "userDid": "did:plc:bob",
                    "deviceId": "dev-b1",
                }]
            }
        });
        let mod_rem_bob_proposals = StagedProposalSummary {
            adds: vec![],
            removes: vec![("did:plc:bob".into(), "dev-b1".into())],
        };
        assert!(verify_commit_manifest_and_authorization(
            cid,
            CommitKindPolicy::BatchMembershipFulfillment,
            12,
            &mod_removes_bob,
            &mod_rem_bob_proposals,
            &prior_leaves,
            Some(&roster),
            None,
            None,
        )
        .is_ok());
    }

    #[test]
    fn batch_leave_needs_an_open_consent_for_each_leaver_and_a_remaining_admin() {
        const SEQUENCED_AT_MS: i64 = 1_766_900_000_000;
        let cid = "550e8400-e29b-41d4-a716-446655440099";
        let roster = json!({
            "did:plc:actor": { "status": "active", "role": "member" },
            "did:plc:admin1": { "status": "active", "role": "admin" },
            "did:plc:admin2": { "status": "active", "role": "admin" },
        });
        let leaves: Vec<(String, String)> = ["actor", "admin1", "admin2"]
            .iter()
            .map(|name| (format!("did:plc:{name}"), "dev".to_owned()))
            .collect();
        let consent = |name: &str, age_ms: i64| VerifiedLeaveRequestRecord {
            conversation_id: cid.into(),
            leave_request_id: format!("leave-{name}"),
            requester_did: format!("did:plc:{name}"),
            prior: json!({ "generation": 0 }),
            seq: 4,
            cancelled: false,
            issued_at_ms: Some(SEQUENCED_AT_MS - age_ms),
        };
        let verify = |removed: &[&str], records: &[VerifiedLeaveRequestRecord]| {
            let body = json!({
                "actorDid": "did:plc:actor",
                "actorDeviceId": "dev",
                "prior": { "generation": 0 },
                "manifest": {
                    "participantChanges": removed.iter().map(|name| json!({
                        "$type": "blue.catbird.chat.defs#removeParticipant",
                        "userDid": format!("did:plc:{name}"),
                    })).collect::<Vec<_>>(),
                    "leafChanges": removed.iter().map(|name| json!({
                        "$type": "blue.catbird.chat.defs#removeLeaf",
                        "userDid": format!("did:plc:{name}"),
                        "deviceId": "dev",
                    })).collect::<Vec<_>>(),
                    "leaveRequestIds": removed
                        .iter()
                        .map(|name| format!("leave-{name}"))
                        .collect::<Vec<_>>(),
                }
            });
            verify_commit_manifest_and_authorization_with(&CommitManifestVerification {
                cid,
                kind: CommitKindPolicy::BatchMembershipFulfillment,
                entry_seq: 10,
                body: &body,
                proposals: &StagedProposalSummary {
                    adds: vec![],
                    removes: removed
                        .iter()
                        .map(|name| (format!("did:plc:{name}"), "dev".to_owned()))
                        .collect(),
                },
                prior_group_leaves: &leaves,
                stored_roster: Some(&roster),
                verified_prior_leave: None,
                canonical_body_prior: None,
                batch_leaves: Some(BatchLeaveConsents {
                    records,
                    sequenced_at_ms: SEQUENCED_AT_MS,
                    is_channel: true,
                }),
            })
        };

        assert!(verify(&["admin1"], &[consent("admin1", 1_000)]).is_ok());

        let mut cancelled = consent("admin1", 1_000);
        cancelled.cancelled = true;
        let mut other_generation = consent("admin1", 1_000);
        other_generation.prior = json!({ "generation": 1 });
        let mut undated = consent("admin1", 1_000);
        undated.issued_at_ms = None;
        for refused in [
            vec![],
            vec![consent("admin1", 86_400_000)],
            vec![consent("admin1", -1)],
            vec![consent("admin2", 1_000)],
            vec![cancelled],
            vec![other_generation],
            vec![undated],
        ] {
            assert!(verify(&["admin1"], &refused).is_err(), "{refused:?}");
        }

        let last_admin = verify(
            &["admin1", "admin2"],
            &[consent("admin1", 1_000), consent("admin2", 1_000)],
        );
        assert!(
            matches!(last_admin, Err(CommitAuthError::InsufficientPermissions(ref why)) if why.contains("last active admin")),
            "{last_admin:?}"
        );
    }
}

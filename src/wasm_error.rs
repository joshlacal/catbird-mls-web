//! Structured, serializable error payloads for the browser WASM boundary.
//!
//! All JS-facing errors from `WasmMlsClient` and `SqliteConn` cross the boundary as
//! [`WasmErrorPayload`] objects with stable `code`, `category`, `recoveryAction`, `retryable`,
//! `httpStatus`, and developer-only `diagnostic` fields. The host UI maps `code`/`category` to
//! plain-language copy and logs `diagnostic` only to the console.

use serde::{Deserialize, Serialize};

/// High-level error domain for UI classification and fallback selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WasmErrorCategory {
    Storage,
    Auth,
    Protocol,
    Network,
    Backup,
    Validation,
    Internal,
}

/// Typed recovery action telling the host UI which action button or guidance to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WasmRecoveryAction {
    Retry,
    Reauthenticate,
    Rebind,
    Rejoin,
    AccessEnded,
    CloseDuplicateTabs,
    CheckStorage,
    None,
}

/// Distinct OPFS / Web Locks storage failure kinds in `sqlite_conn.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpfsErrorKind {
    /// `navigator.locks` is unavailable or rejected by the browser environment.
    WebLocksUnavailable,
    /// Another tab or Dedicated Worker already holds the exclusive OPFS owner lock.
    DuplicateWorkerOwnership,
    /// Transient OPFS lock contention (released mid-acquisition or busy while DBs are open).
    OpfsLockContention,
    /// OPFS SAH pool installation, resume, capacity expansion, or VFS registration failed.
    OpfsPoolInitFailed,
    /// Browser storage quota or OPFS SAH pool capacity was exhausted (`QuotaExceededError` / `SQLITE_FULL`).
    OpfsQuotaExceeded,
    /// An OPFS synchronous file write, truncate, or flush failed (`SQLITE_IOERR_WRITE` / `TRUNCATE` / `FSYNC`).
    OpfsWriteFailed,
}

/// Typed error payload serialized across the WASM boundary instead of plain `JsValue::from_str`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmErrorPayload {
    pub code: String,
    pub category: WasmErrorCategory,
    pub recovery_action: WasmRecoveryAction,
    pub retryable: bool,
    pub http_status: Option<u16>,
    pub diagnostic: String,
}

impl WasmErrorPayload {
    pub fn new(
        code: impl Into<String>,
        category: WasmErrorCategory,
        recovery_action: WasmRecoveryAction,
        retryable: bool,
        http_status: Option<u16>,
        diagnostic: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            category,
            recovery_action,
            retryable,
            http_status,
            diagnostic: diagnostic.into(),
        }
    }

    /// Build a payload for one of the distinct OPFS / Web Locks failure kinds.
    pub fn from_opfs_kind(kind: OpfsErrorKind, diagnostic: impl Into<String>) -> Self {
        let diag = diagnostic.into();
        match kind {
            OpfsErrorKind::WebLocksUnavailable => Self::new(
                "WebLocksUnavailable",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CheckStorage,
                false,
                None,
                diag,
            ),
            OpfsErrorKind::DuplicateWorkerOwnership => Self::new(
                "DuplicateWorkerOwnership",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CloseDuplicateTabs,
                true,
                None,
                diag,
            ),
            OpfsErrorKind::OpfsLockContention => Self::new(
                "OpfsLockContention",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CloseDuplicateTabs,
                true,
                None,
                diag,
            ),
            OpfsErrorKind::OpfsPoolInitFailed => Self::new(
                "OpfsPoolInitFailed",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CheckStorage,
                true,
                None,
                diag,
            ),
            OpfsErrorKind::OpfsQuotaExceeded => Self::new(
                "OpfsQuotaExceeded",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CheckStorage,
                false,
                None,
                diag,
            ),
            OpfsErrorKind::OpfsWriteFailed => Self::new(
                "OpfsWriteFailed",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CheckStorage,
                false,
                None,
                diag,
            ),
        }
    }

    /// Classify a raw SQLite result code and optional OPFS kind into a typed storage payload.
    pub fn from_sqlite_code(
        sqlite_code: i32,
        opfs_kind: Option<OpfsErrorKind>,
        diagnostic: impl Into<String>,
    ) -> Self {
        let diag = diagnostic.into();
        if let Some(kind) = opfs_kind {
            return Self::from_opfs_kind(kind, diag);
        }
        if let Some(inferred) = infer_opfs_kind_from_sqlite(sqlite_code, &diag) {
            return Self::from_opfs_kind(inferred, diag);
        }
        Self::new(
            "SqliteError",
            WasmErrorCategory::Storage,
            WasmRecoveryAction::CheckStorage,
            true,
            None,
            diag,
        )
    }

    /// Serialize this payload to a plain JS object (`{ code, category, recoveryAction, retryable, httpStatus, diagnostic }`).
    #[cfg(target_arch = "wasm32")]
    pub fn to_js_value(&self) -> wasm_bindgen::JsValue {
        let serializer = serde_wasm_bindgen::Serializer::json_compatible();
        match serde::Serialize::serialize(self, &serializer) {
            Ok(val) => val,
            Err(_) => wasm_bindgen::JsValue::from_str(&self.code),
        }
    }
}

/// Extract a diagnostic string from a `JsValue` error (works for both `WasmErrorPayload` objects
/// and legacy plain strings). Useful in tests and internal logging.
#[cfg(target_arch = "wasm32")]
pub fn js_error_diagnostic(err: &wasm_bindgen::JsValue) -> String {
    if let Some(s) = err.as_string() {
        return s;
    }
    if let Ok(diag) = js_sys::Reflect::get(err, &wasm_bindgen::JsValue::from_str("diagnostic")) {
        if let Some(s) = diag.as_string() {
            return s;
        }
    }
    if let Ok(msg) = js_sys::Reflect::get(err, &wasm_bindgen::JsValue::from_str("message")) {
        if let Some(s) = msg.as_string() {
            return s;
        }
    }
    format!("{err:?}")
}

/// Return `true` when `text` indicates browser storage quota or OPFS pool slot exhaustion.
pub fn is_quota_exceeded_diagnostic(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("quotaexceedederror")
        || lower.contains("quota exceeded")
        || lower.contains("database or disk is full")
        || lower.contains("disk is full")
        || lower.contains("no space left")
        || lower.contains("sqlite_full")
        || lower.contains("no unused file slots")
        || lower.contains("unable to allocate memory for file data or pool capacity")
        || lower.contains("opfsquotaexceeded")
        || extract_sqlite_error_code(text).is_some_and(|code| (code & 0xff) == 13)
}

/// Return `true` when `text` indicates a concrete OPFS synchronous write/truncate/fsync failure.
pub fn is_opfs_write_failed_diagnostic(text: &str) -> bool {
    if is_quota_exceeded_diagnostic(text) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("sqlite_ioerr_write")
        || lower.contains("sqlite_ioerr_fsync")
        || lower.contains("sqlite_ioerr_dir_fsync")
        || lower.contains("sqlite_ioerr_truncate")
        || lower.contains("opfswritefailed")
        || lower.contains("write file:")
        || lower.contains("truncate file:")
        || lower.contains("flush file:")
        || extract_sqlite_error_code(text)
            .is_some_and(|code| matches!(code, 778 | 1034 | 1290 | 1546))
}

/// Extract the numeric SQLite result code from a `WasmSqliteError` message (`SQLite error (<code>): ...`).
pub fn extract_sqlite_error_code(text: &str) -> Option<i32> {
    let marker = "SQLite error (";
    let start = text.find(marker)? + marker.len();
    let tail = &text[start..];
    let end = tail.find("):")?;
    tail[..end].trim().parse::<i32>().ok()
}

/// Infer a specific [`OpfsErrorKind`] from a raw SQLite primary/extended code and diagnostic string.
pub fn infer_opfs_kind_from_sqlite(sqlite_code: i32, diagnostic: &str) -> Option<OpfsErrorKind> {
    let primary = sqlite_code & 0xff;
    // SQLITE_FULL = 13 (also emitted by sqlite-wasm-vfs when OPFS throws QuotaExceededError).
    if primary == 13 || is_quota_exceeded_diagnostic(diagnostic) {
        return Some(OpfsErrorKind::OpfsQuotaExceeded);
    }
    // SQLITE_BUSY = 5, SQLITE_LOCKED = 6.
    if primary == 5 || primary == 6 {
        return Some(OpfsErrorKind::OpfsLockContention);
    }
    // Extended VFS write/sync/truncate codes:
    // SQLITE_IOERR_WRITE = 778, SQLITE_IOERR_FSYNC = 1034,
    // SQLITE_IOERR_DIR_FSYNC = 1290, SQLITE_IOERR_TRUNCATE = 1546.
    if matches!(sqlite_code, 778 | 1034 | 1290 | 1546)
        || is_opfs_write_failed_diagnostic(diagnostic)
    {
        return Some(OpfsErrorKind::OpfsWriteFailed);
    }
    None
}

/// Extract an HTTP status code from a diagnostic message like `returned HTTP 503: ...`.
pub fn extract_http_status(text: &str) -> Option<u16> {
    for marker in ["returned HTTP ", "HTTP ", "failed: "] {
        if let Some(idx) = text.find(marker) {
            let rest = &text[idx + marker.len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.len() == 3 {
                if let Ok(status) = digits.parse::<u16>() {
                    if (100..=599).contains(&status) {
                        return Some(status);
                    }
                }
            }
        }
    }
    None
}

/// Extract an XRPC protocol error code from a delivery service refusal string.
pub fn extract_protocol_code(text: &str) -> Option<String> {
    if let Some(marker) = text.find(" returned HTTP ") {
        let tail = &text[marker..];
        if let Some(body_start) = tail.find('{') {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&tail[body_start..]) {
                if let Some(code) = val.get("error").and_then(|v| v.as_str()) {
                    if !code.is_empty() && code.bytes().all(|b| b.is_ascii_alphabetic()) {
                        return Some(code.to_string());
                    }
                }
            }
        }
        // Fallback: scan `"error":"<Code>"` in truncated JSON excerpts.
        if let Some(err_key) = tail.find("\"error\"") {
            let after_key = &tail[err_key + "\"error\"".len()..];
            if let Some(colon) = after_key.find(':') {
                let after_colon = after_key[colon + 1..].trim_start();
                if let Some(after_quote) = after_colon.strip_prefix('"') {
                    let code: String = after_quote.chars().take_while(|c| *c != '"').collect();
                    if !code.is_empty() && code.bytes().all(|b| b.is_ascii_alphabetic()) {
                        return Some(code);
                    }
                }
            }
        }
    }

    const KNOWN_CODES: &[&str] = &[
        "ChannelHasDepartedMember",
        "ChannelMembersUnchecked",
        "NotAllowedByInviteLink",
        "BlockedRelationship",
        "RemovedFromConversation",
        "GroupFull",
        "InviteLinkRevoked",
        "InviteLinkExpired",
        "InviteLinkExhausted",
        "InviteLinkNotFound",
        "InviteLinkLimitReached",
        "DevicePendingApproval",
        "JoinRequestNotFound",
        "DirectParticipantMutationForbidden",
        "LastAdminCannotLeave",
        "RateLimited",
        "CapacityUnavailable",
        "RelationshipPolicyUnavailable",
        "ServiceUnavailable",
        "MessagesDisabled",
        "GroupInvitesDisabled",
        "NotFollowedByRecipient",
        "InvitationLimitReached",
        "RecipientNotReady",
        "ConversationAlreadyExists",
        "ConversationNotFound",
        "NotMember",
        "MessageTooLarge",
        "EpochMismatch",
        "StaleCoordinates",
        "MissingOAuthScopes",
        "Unauthorized",
        "Forbidden",
    ];
    for code in KNOWN_CODES {
        if text.contains(code) {
            return Some((*code).to_string());
        }
    }
    None
}

/// Build a typed [`WasmErrorPayload`] for a known XRPC/protocol code.
pub fn payload_for_protocol_code(
    code: &str,
    http_status: Option<u16>,
    diagnostic: String,
) -> WasmErrorPayload {
    match code {
        "RateLimited"
        | "CapacityUnavailable"
        | "RelationshipPolicyUnavailable"
        | "ServiceUnavailable" => WasmErrorPayload::new(
            code,
            WasmErrorCategory::Network,
            WasmRecoveryAction::Retry,
            true,
            http_status,
            diagnostic,
        ),
        // Nothing was sent; the same message can go out once the member list is right.
        "ChannelHasDepartedMember" | "ChannelMembersUnchecked" => WasmErrorPayload::new(
            code,
            WasmErrorCategory::Protocol,
            WasmRecoveryAction::Retry,
            true,
            http_status,
            diagnostic,
        ),
        "EpochMismatch" | "StaleCoordinates" => WasmErrorPayload::new(
            code,
            WasmErrorCategory::Protocol,
            WasmRecoveryAction::Rejoin,
            true,
            http_status,
            diagnostic,
        ),
        "RemovedFromConversation" | "NotMember" => WasmErrorPayload::new(
            code,
            WasmErrorCategory::Protocol,
            WasmRecoveryAction::AccessEnded,
            false,
            http_status,
            diagnostic,
        ),
        "Unauthorized" | "MissingOAuthScopes" | "InsufficientPermissions" => WasmErrorPayload::new(
            code,
            WasmErrorCategory::Auth,
            WasmRecoveryAction::Reauthenticate,
            false,
            http_status,
            diagnostic,
        ),
        "Forbidden" | "DevicePendingApproval" => WasmErrorPayload::new(
            code,
            WasmErrorCategory::Auth,
            WasmRecoveryAction::Rebind,
            false,
            http_status,
            diagnostic,
        ),
        other => WasmErrorPayload::new(
            other,
            WasmErrorCategory::Protocol,
            WasmRecoveryAction::None,
            false,
            http_status,
            diagnostic,
        ),
    }
}

/// Classify a free-form diagnostic message (e.g. from `MLSError::Internal` or `InvalidState`)
/// into a structured [`WasmErrorPayload`].
pub fn classify_diagnostic_message(
    diagnostic: String,
    default_code: &str,
    default_category: WasmErrorCategory,
) -> WasmErrorPayload {
    let http_status = extract_http_status(&diagnostic);
    let lower = diagnostic.to_ascii_lowercase();

    // 1. OAuth / Spaces scope refusal.
    if lower.contains("re-authentication is required to grant atproto spaces")
        || lower.contains("insufficient_permissions")
        || lower.contains("insufficient permissions")
        || lower.contains("missingoauthscopes")
    {
        return WasmErrorPayload::new(
            "InsufficientPermissions",
            WasmErrorCategory::Auth,
            WasmRecoveryAction::Reauthenticate,
            false,
            http_status,
            diagnostic,
        );
    }

    // 2. Explicit protocol error code from XRPC / delivery service.
    if let Some(code) = extract_protocol_code(&diagnostic) {
        return payload_for_protocol_code(&code, http_status, diagnostic);
    }

    // 3. Backup / recovery / pairing errors.
    if lower.contains("checksum")
        || lower.contains("invalid recovery code")
        || lower.contains("bad recovery")
    {
        return WasmErrorPayload::new(
            "InvalidRecoveryCode",
            WasmErrorCategory::Backup,
            WasmRecoveryAction::None,
            false,
            http_status,
            diagnostic,
        );
    }
    if lower.contains("no backup") || lower.contains("no archive") {
        return WasmErrorPayload::new(
            "BackupNotFound",
            WasmErrorCategory::Backup,
            WasmRecoveryAction::None,
            false,
            http_status,
            diagnostic,
        );
    }
    if lower.contains("session not found") || lower.contains("pairing expired") {
        return WasmErrorPayload::new(
            "PairingSessionExpired",
            WasmErrorCategory::Backup,
            WasmRecoveryAction::Retry,
            true,
            http_status,
            diagnostic,
        );
    }

    // 4. Explicit OPFS quota / SQLite write failures (must run before loose substring
    // heuristics such as "signer" or "binding" so e.g. "persist signer: SQLite error (13)"
    // surfaces as OpfsQuotaExceeded rather than DeviceBindingError).
    if is_quota_exceeded_diagnostic(&diagnostic) {
        return WasmErrorPayload::from_opfs_kind(OpfsErrorKind::OpfsQuotaExceeded, diagnostic);
    }
    if let Some(sqlite_code) = extract_sqlite_error_code(&diagnostic) {
        return WasmErrorPayload::from_sqlite_code(sqlite_code, None, diagnostic);
    }
    if is_opfs_write_failed_diagnostic(&diagnostic) {
        return WasmErrorPayload::from_opfs_kind(OpfsErrorKind::OpfsWriteFailed, diagnostic);
    }

    // 5. HTTP status classification.
    if let Some(status) = http_status {
        return match status {
            401 => WasmErrorPayload::new(
                "Unauthorized",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Reauthenticate,
                false,
                Some(status),
                diagnostic,
            ),
            403 => WasmErrorPayload::new(
                "Forbidden",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Rebind,
                false,
                Some(status),
                diagnostic,
            ),
            404 => WasmErrorPayload::new(
                "NotFound",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                Some(status),
                diagnostic,
            ),
            429 => WasmErrorPayload::new(
                "RateLimited",
                WasmErrorCategory::Network,
                WasmRecoveryAction::Retry,
                true,
                Some(status),
                diagnostic,
            ),
            408 | 500..=599 => WasmErrorPayload::new(
                "ServiceUnavailable",
                WasmErrorCategory::Network,
                WasmRecoveryAction::Retry,
                true,
                Some(status),
                diagnostic,
            ),
            _ => WasmErrorPayload::new(
                default_code,
                default_category,
                WasmRecoveryAction::None,
                false,
                Some(status),
                diagnostic,
            ),
        };
    }

    // 5. Auth / device binding / session errors.
    if lower.contains("not authenticated")
        || lower.contains("missing auth token")
        || lower.contains("auth token")
        || lower.contains("session expired")
        || lower.contains("unauthorized")
    {
        return WasmErrorPayload::new(
            "Unauthorized",
            WasmErrorCategory::Auth,
            WasmRecoveryAction::Reauthenticate,
            false,
            None,
            diagnostic,
        );
    }
    if lower.contains("dpop") || lower.contains("binding") || lower.contains("signer") {
        return WasmErrorPayload::new(
            "DeviceBindingError",
            WasmErrorCategory::Auth,
            WasmRecoveryAction::Rebind,
            false,
            None,
            diagnostic,
        );
    }

    // 6. Network / timeout errors.
    if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("failed to fetch")
        || lower.contains("network")
        || lower.contains("econnrefused")
        || lower.contains("econnreset")
    {
        return WasmErrorPayload::new(
            "NetworkError",
            WasmErrorCategory::Network,
            WasmRecoveryAction::Retry,
            true,
            None,
            diagnostic,
        );
    }

    // 7. Storage errors that bubbled through MLSError::Internal.
    if lower.contains("sqlite") || lower.contains("opfs") || lower.contains("sahpool") {
        return WasmErrorPayload::new(
            "StorageError",
            WasmErrorCategory::Storage,
            WasmRecoveryAction::CheckStorage,
            true,
            None,
            diagnostic,
        );
    }

    WasmErrorPayload::new(
        default_code,
        default_category,
        WasmRecoveryAction::Retry,
        false,
        None,
        diagnostic,
    )
}

#[cfg(target_arch = "wasm32")]
impl From<&crate::sqlite_conn::WasmSqliteError> for WasmErrorPayload {
    fn from(err: &crate::sqlite_conn::WasmSqliteError) -> Self {
        use crate::sqlite_conn::WasmSqliteError;
        let diagnostic = err.to_string();
        match err {
            WasmSqliteError::Sqlite {
                code, opfs_kind, ..
            } => Self::from_sqlite_code(*code, *opfs_kind, diagnostic),
            WasmSqliteError::Serialization(_) => Self::new(
                "StorageSerializationError",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CheckStorage,
                false,
                None,
                diagnostic,
            ),
            WasmSqliteError::NullPointer => Self::new(
                "StorageInternalError",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CheckStorage,
                false,
                None,
                diagnostic,
            ),
            WasmSqliteError::UnsupportedDataGeneration(_) => Self::new(
                "UnsupportedDataGeneration",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CheckStorage,
                false,
                None,
                diagnostic,
            ),
        }
    }
}

#[cfg(target_arch = "wasm32")]
impl From<crate::sqlite_conn::WasmSqliteError> for WasmErrorPayload {
    fn from(err: crate::sqlite_conn::WasmSqliteError) -> Self {
        Self::from(&err)
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn sqlite_to_js_err(err: crate::sqlite_conn::WasmSqliteError) -> wasm_bindgen::JsValue {
    WasmErrorPayload::from(&err).to_js_value()
}

#[cfg(target_arch = "wasm32")]
impl From<&catbird_mls::MLSError> for WasmErrorPayload {
    fn from(err: &catbird_mls::MLSError) -> Self {
        use catbird_mls::MLSError;
        let diagnostic = err.to_string();
        match err {
            MLSError::InvalidInput { .. } => Self::new(
                "InvalidInput",
                WasmErrorCategory::Validation,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::InvalidArgument(_) => Self::new(
                "InvalidArgument",
                WasmErrorCategory::Validation,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::InvalidGroupId => Self::new(
                "InvalidGroupId",
                WasmErrorCategory::Validation,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::InvalidData => Self::new(
                "InvalidData",
                WasmErrorCategory::Validation,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::InvalidUtf8(_) => Self::new(
                "InvalidUtf8",
                WasmErrorCategory::Validation,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::OperationNotSupported { .. } => Self::new(
                "OperationNotSupported",
                WasmErrorCategory::Validation,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::GroupNotFound { .. } => Self::new(
                "ConversationNotFound",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::RequestImportExpired => Self::new(
                "RequestImportExpired",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::InvalidKeyPackage => Self::new(
                "InvalidKeyPackage",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Rebind,
                false,
                None,
                diagnostic,
            ),
            MLSError::AddMembersFailed { .. } => classify_diagnostic_message(
                diagnostic,
                "AddMembersFailed",
                WasmErrorCategory::Protocol,
            ),
            MLSError::EncryptionFailed => Self::new(
                "EncryptionFailed",
                WasmErrorCategory::Internal,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::DecryptionFailed => Self::new(
                "DecryptionFailed",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Rejoin,
                false,
                None,
                diagnostic,
            ),
            MLSError::SerializationError | MLSError::Serialization(_) => Self::new(
                "SerializationError",
                WasmErrorCategory::Internal,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::OpenMLSError => Self::new(
                "OpenMlsError",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::OpenMLS(_) => {
                if is_quota_exceeded_diagnostic(&diagnostic)
                    || extract_sqlite_error_code(&diagnostic).is_some()
                    || is_opfs_write_failed_diagnostic(&diagnostic)
                {
                    classify_diagnostic_message(
                        diagnostic,
                        "OpenMlsError",
                        WasmErrorCategory::Protocol,
                    )
                } else {
                    Self::new(
                        "OpenMlsError",
                        WasmErrorCategory::Protocol,
                        WasmRecoveryAction::Retry,
                        true,
                        None,
                        diagnostic,
                    )
                }
            }
            MLSError::SecretExportFailed => Self::new(
                "SecretExportFailed",
                WasmErrorCategory::Internal,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::CommitProcessingFailed { .. } => classify_diagnostic_message(
                diagnostic,
                "CommitProcessingFailed",
                WasmErrorCategory::Protocol,
            ),
            MLSError::InvalidCommit => Self::new(
                "InvalidCommit",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Rejoin,
                false,
                None,
                diagnostic,
            ),
            MLSError::ContextNotInitialized => Self::new(
                "ContextNotInitialized",
                WasmErrorCategory::Internal,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::ContextClosed => Self::new(
                "ContextClosed",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::WireFormatPolicyViolation { .. } => Self::new(
                "WireFormatPolicyViolation",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::MergeFailed => Self::new(
                "MergeFailed",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Rejoin,
                true,
                None,
                diagnostic,
            ),
            MLSError::NoMatchingKeyPackage { .. } => Self::new(
                "NoMatchingKeyPackage",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Rebind,
                true,
                None,
                diagnostic,
            ),
            MLSError::KeyPackageDesyncDetected { .. } => Self::new(
                "KeyPackageDesyncDetected",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Rebind,
                true,
                None,
                diagnostic,
            ),
            MLSError::WelcomeConsumed => Self::new(
                "WelcomeConsumed",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::StorageError => Self::new(
                "StorageError",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CheckStorage,
                true,
                None,
                diagnostic,
            ),
            MLSError::StorageFailed => Self::new(
                "StorageFailed",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CheckStorage,
                true,
                None,
                diagnostic,
            ),
            MLSError::MemberNotFound { .. } => Self::new(
                "MemberNotFound",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::CannotRemoveLastAdmin => Self::new(
                "LastAdminCannotLeave",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::InsufficientPermissions { .. } => Self::new(
                "InsufficientPermissions",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Reauthenticate,
                false,
                None,
                diagnostic,
            ),
            MLSError::InvalidProposalRef => Self::new(
                "InvalidProposalRef",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::LockPoisoned { .. } => Self::new(
                "LockPoisoned",
                WasmErrorCategory::Internal,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::NullPointer(_) => Self::new(
                "NullPointer",
                WasmErrorCategory::Internal,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::InvalidContext => Self::new(
                "InvalidContext",
                WasmErrorCategory::Internal,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::TlsCodec(_) => Self::new(
                "TlsCodecError",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::Internal(_) => classify_diagnostic_message(
                diagnostic,
                "InternalError",
                WasmErrorCategory::Internal,
            ),
            MLSError::ThreadSafety(_) => Self::new(
                "ThreadSafetyError",
                WasmErrorCategory::Internal,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::Panic(_) => Self::new(
                "InternalPanic",
                WasmErrorCategory::Internal,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::InvalidState(_) => {
                classify_diagnostic_message(diagnostic, "InvalidState", WasmErrorCategory::Internal)
            }
            MLSError::Cryptography(_) => Self::new(
                "CryptographyError",
                WasmErrorCategory::Internal,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::EpochMismatch { .. } => Self::new(
                "EpochMismatch",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Rejoin,
                true,
                None,
                diagnostic,
            ),
            MLSError::ForkDetected { .. } => Self::new(
                "ForkDetected",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Rejoin,
                false,
                None,
                diagnostic,
            ),
            MLSError::RosterUnverified { .. } => Self::new(
                "RosterUnverified",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::SyncIncomplete { failures, .. } => {
                if let Some(first) = failures.first() {
                    let mut inner = Self::from(first.error.as_ref());
                    inner.diagnostic = diagnostic;
                    inner
                } else {
                    Self::new(
                        "SyncIncomplete",
                        WasmErrorCategory::Protocol,
                        WasmRecoveryAction::Retry,
                        true,
                        None,
                        diagnostic,
                    )
                }
            }
            MLSError::AdmissionProofUnavailable { .. } => Self::new(
                "AdmissionProofUnavailable",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Retry,
                false,
                None,
                diagnostic,
            ),
            MLSError::GroupCreationPending {
                last_error_code, ..
            } => {
                let code = if last_error_code.trim().is_empty() {
                    "GroupCreationPending"
                } else {
                    last_error_code.trim()
                };
                Self::new(
                    code,
                    WasmErrorCategory::Protocol,
                    WasmRecoveryAction::Retry,
                    true,
                    None,
                    diagnostic,
                )
            }
            MLSError::GroupCreationNeedsUserAction { .. } => Self::new(
                "GroupCreationNeedsUserAction",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::GroupCreationRejected { code, .. } => {
                payload_for_protocol_code(code.trim(), None, diagnostic)
            }
            MLSError::GroupCreationCancellationUnproven { .. } => Self::new(
                "GroupCreationCancellationUnproven",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::LocalStateFormatUnsupported { .. } => Self::new(
                "LocalStateFormatUnsupported",
                WasmErrorCategory::Storage,
                WasmRecoveryAction::CheckStorage,
                false,
                None,
                diagnostic,
            ),
            MLSError::DirectRequestPending { .. } => Self::new(
                "DirectRequestPending",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::DirectRequestCancellationUnproven { .. } => Self::new(
                "DirectRequestCancellationUnproven",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::AuthRequired { .. } => Self::new(
                "AuthRequired",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Reauthenticate,
                false,
                None,
                diagnostic,
            ),
            MLSError::NotAuthorized { .. } => Self::new(
                "NotAuthorized",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Rebind,
                false,
                None,
                diagnostic,
            ),
            MLSError::InvalidSignature { .. } => Self::new(
                "InvalidSignature",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Rebind,
                false,
                None,
                diagnostic,
            ),
            MLSError::DeviceKeyMismatch { .. } => Self::new(
                "DeviceKeyMismatch",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Rebind,
                false,
                None,
                diagnostic,
            ),
            MLSError::DeviceNotRegistered { .. } => Self::new(
                "DeviceNotRegistered",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Rebind,
                false,
                None,
                diagnostic,
            ),
            MLSError::DeviceRevoked { .. } => Self::new(
                "DeviceRevoked",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Rebind,
                false,
                None,
                diagnostic,
            ),
            MLSError::ArchiveRestorePending => Self::new(
                "ArchiveRestorePending",
                WasmErrorCategory::Backup,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::Transport {
                status, retryable, ..
            } => Self::new(
                "Transport",
                WasmErrorCategory::Network,
                if *retryable {
                    WasmRecoveryAction::Retry
                } else {
                    WasmRecoveryAction::None
                },
                *retryable,
                *status,
                diagnostic,
            ),
            MLSError::EnrollmentDeviceIdentityMismatch => Self::new(
                "EnrollmentDeviceIdentityMismatch",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Rebind,
                false,
                None,
                diagnostic,
            ),
            MLSError::SpacesUnsupportedByPds { .. } => Self::new(
                "SpacesUnsupportedByPds",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::ChannelAuthorizationRequired { .. } => Self::new(
                "ChannelAuthorizationRequired",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::DelegationTokenRejected { .. } => Self::new(
                "DelegationTokenRejected",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::ChannelAccessDenied { .. } => Self::new(
                "ChannelAccessDenied",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::AccessEnded,
                false,
                None,
                diagnostic,
            ),
            MLSError::PublicReadSpaceForbidden { .. } => Self::new(
                "PublicReadSpaceForbidden",
                WasmErrorCategory::Protocol,
                WasmRecoveryAction::None,
                false,
                None,
                diagnostic,
            ),
            MLSError::ChannelAuthRateLimited { .. } => Self::new(
                "ChannelAuthRateLimited",
                WasmErrorCategory::Network,
                WasmRecoveryAction::Retry,
                true,
                None,
                diagnostic,
            ),
            MLSError::PendingDeviceAccess { .. } => Self::new(
                "DevicePendingApproval",
                WasmErrorCategory::Auth,
                WasmRecoveryAction::Rebind,
                false,
                None,
                diagnostic,
            ),
        }
    }
}

#[cfg(target_arch = "wasm32")]
impl From<catbird_mls::MLSError> for WasmErrorPayload {
    fn from(err: catbird_mls::MLSError) -> Self {
        Self::from(&err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_serializes_with_camel_case_fields() {
        let payload = WasmErrorPayload::new(
            "OpfsLockContention",
            WasmErrorCategory::Storage,
            WasmRecoveryAction::CloseDuplicateTabs,
            true,
            Some(503),
            "SQLite error (5): lock busy",
        );
        let json = serde_json::to_value(&payload).expect("serialize payload");
        assert_eq!(json["code"], "OpfsLockContention");
        assert_eq!(json["category"], "storage");
        assert_eq!(json["recoveryAction"], "close-duplicate-tabs");
        assert_eq!(json["retryable"], true);
        assert_eq!(json["httpStatus"], 503);
        assert_eq!(json["diagnostic"], "SQLite error (5): lock busy");
    }

    #[test]
    fn opfs_error_kinds_map_to_distinct_stable_codes() {
        let web_locks = WasmErrorPayload::from_opfs_kind(
            OpfsErrorKind::WebLocksUnavailable,
            "Web Locks API missing",
        );
        assert_eq!(web_locks.code, "WebLocksUnavailable");
        assert_eq!(web_locks.category, WasmErrorCategory::Storage);
        assert_eq!(web_locks.recovery_action, WasmRecoveryAction::CheckStorage);
        assert!(!web_locks.retryable);

        let dup_worker = WasmErrorPayload::from_opfs_kind(
            OpfsErrorKind::DuplicateWorkerOwnership,
            "held by another Worker",
        );
        assert_eq!(dup_worker.code, "DuplicateWorkerOwnership");
        assert_eq!(dup_worker.category, WasmErrorCategory::Storage);
        assert_eq!(
            dup_worker.recovery_action,
            WasmRecoveryAction::CloseDuplicateTabs
        );
        assert!(dup_worker.retryable);

        let contention = WasmErrorPayload::from_opfs_kind(
            OpfsErrorKind::OpfsLockContention,
            "released during acquisition",
        );
        assert_eq!(contention.code, "OpfsLockContention");
        assert_eq!(contention.category, WasmErrorCategory::Storage);
        assert_eq!(
            contention.recovery_action,
            WasmRecoveryAction::CloseDuplicateTabs
        );
        assert!(contention.retryable);

        let pool_init = WasmErrorPayload::from_opfs_kind(
            OpfsErrorKind::OpfsPoolInitFailed,
            "sahpool install failed",
        );
        assert_eq!(pool_init.code, "OpfsPoolInitFailed");
        assert_eq!(pool_init.category, WasmErrorCategory::Storage);
        assert_eq!(pool_init.recovery_action, WasmRecoveryAction::CheckStorage);
        assert!(pool_init.retryable);
    }

    #[test]
    fn sqlite_busy_and_generic_sqlite_codes_classify_cleanly() {
        let busy =
            WasmErrorPayload::from_sqlite_code(5, None, "SQLite error (5): database is locked");
        assert_eq!(busy.code, "OpfsLockContention");
        assert_eq!(busy.category, WasmErrorCategory::Storage);
        assert_eq!(busy.recovery_action, WasmRecoveryAction::CloseDuplicateTabs);

        let ioerr =
            WasmErrorPayload::from_sqlite_code(10, None, "SQLite error (10): disk I/O error");
        assert_eq!(ioerr.code, "SqliteError");
        assert_eq!(ioerr.category, WasmErrorCategory::Storage);
        assert_eq!(ioerr.recovery_action, WasmRecoveryAction::CheckStorage);

        let full = WasmErrorPayload::from_sqlite_code(
            13,
            None,
            "SQLite error (13): database or disk is full",
        );
        assert_eq!(full.code, "OpfsQuotaExceeded");
        assert_eq!(full.category, WasmErrorCategory::Storage);
        assert_eq!(full.recovery_action, WasmRecoveryAction::CheckStorage);
        assert!(!full.retryable);

        let ext_full = WasmErrorPayload::from_sqlite_code(
            13 | (1 << 8),
            None,
            "SQLite error (269): QuotaExceededError",
        );
        assert_eq!(ext_full.code, "OpfsQuotaExceeded");
        assert!(!ext_full.retryable);

        let write_err =
            WasmErrorPayload::from_sqlite_code(778, None, "SQLite error (778): disk I/O error");
        assert_eq!(write_err.code, "OpfsWriteFailed");
        assert_eq!(write_err.category, WasmErrorCategory::Storage);
        assert_eq!(write_err.recovery_action, WasmRecoveryAction::CheckStorage);
        assert!(!write_err.retryable);
    }

    #[test]
    fn quota_exceeded_and_opfs_write_diagnostics_surface_typed_non_retryable_errors() {
        for diag in [
            "OPFS initialization failed: write file: QuotaExceededError: The quota has been exceeded.",
            "Protected OPFS capacity unavailable: no unused file slots; increase the pool capacity",
            "persist enrolled signer: SQLite error (13): database or disk is full",
            "WebCrypto DPoP key store rejected: QuotaExceededError: IndexedDB full",
        ] {
            let payload = classify_diagnostic_message(
                diag.to_string(),
                "InternalError",
                WasmErrorCategory::Internal,
            );
            assert_eq!(payload.code, "OpfsQuotaExceeded", "diag={diag}");
            assert_eq!(payload.category, WasmErrorCategory::Storage);
            assert_eq!(payload.recovery_action, WasmRecoveryAction::CheckStorage);
            assert!(!payload.retryable, "quota exhaustion must not blind-retry: {diag}");
        }

        for diag in [
            "commit staged welcome: SQLite error (778): disk I/O error",
            "SQLite error (1546): truncate file: NoModificationAllowedError",
            "SQLite error (1034): fsync failed",
        ] {
            let payload = classify_diagnostic_message(
                diag.to_string(),
                "InternalError",
                WasmErrorCategory::Internal,
            );
            assert_eq!(payload.code, "OpfsWriteFailed", "diag={diag}");
            assert_eq!(payload.category, WasmErrorCategory::Storage);
            assert_eq!(payload.recovery_action, WasmRecoveryAction::CheckStorage);
            assert!(!payload.retryable);
        }
    }

    #[test]
    fn classifies_protocol_http_scope_and_backup_diagnostics() {
        let policy = classify_diagnostic_message(
            "Internal error: POST blue.catbird.chat.createConversation returned HTTP 503: {\"error\":\"RelationshipPolicyUnavailable\"}".into(),
            "InternalError",
            WasmErrorCategory::Internal,
        );
        assert_eq!(policy.code, "RelationshipPolicyUnavailable");
        assert_eq!(policy.category, WasmErrorCategory::Network);
        assert_eq!(policy.recovery_action, WasmRecoveryAction::Retry);
        assert!(policy.retryable);
        assert_eq!(policy.http_status, Some(503));

        let scope = classify_diagnostic_message(
            "Insufficient permissions: Re-authentication is required to grant ATProto Spaces backup permissions (space:blue.catbird.partridge.mailbox?action=create)".into(),
            "InternalError",
            WasmErrorCategory::Internal,
        );
        assert_eq!(scope.code, "InsufficientPermissions");
        assert_eq!(scope.category, WasmErrorCategory::Auth);
        assert_eq!(scope.recovery_action, WasmRecoveryAction::Reauthenticate);
        assert!(!scope.retryable);

        let removed = classify_diagnostic_message(
            "POST blue.catbird.chat.redeemInviteLink returned HTTP 403: {\"error\":\"RemovedFromConversation\"}".into(),
            "InternalError",
            WasmErrorCategory::Internal,
        );
        assert_eq!(removed.code, "RemovedFromConversation");
        assert_eq!(removed.category, WasmErrorCategory::Protocol);
        assert_eq!(removed.recovery_action, WasmRecoveryAction::AccessEnded);
        assert_eq!(removed.http_status, Some(403));

        let bad_recovery = classify_diagnostic_message(
            "Invalid recovery code checksum mismatch".into(),
            "InternalError",
            WasmErrorCategory::Internal,
        );
        assert_eq!(bad_recovery.code, "InvalidRecoveryCode");
        assert_eq!(bad_recovery.category, WasmErrorCategory::Backup);
    }

    #[cfg(target_arch = "wasm32")]
    #[test]
    fn mls_error_and_sqlite_error_variants_map_to_expected_payloads() {
        use crate::sqlite_conn::WasmSqliteError;
        use catbird_mls::MLSError;

        let perms = WasmErrorPayload::from(&MLSError::InsufficientPermissions {
            operation: "space:blue.catbird.partridge.mailbox".into(),
        });
        assert_eq!(perms.code, "InsufficientPermissions");
        assert_eq!(perms.category, WasmErrorCategory::Auth);
        assert_eq!(perms.recovery_action, WasmRecoveryAction::Reauthenticate);

        let epoch = WasmErrorPayload::from(&MLSError::EpochMismatch {
            local: 2,
            remote: 3,
        });
        assert_eq!(epoch.code, "EpochMismatch");
        assert_eq!(epoch.category, WasmErrorCategory::Protocol);
        assert_eq!(epoch.recovery_action, WasmRecoveryAction::Rejoin);
        assert!(epoch.retryable);

        let pending = WasmErrorPayload::from(&MLSError::PendingDeviceAccess {
            reason: "pending".into(),
        });
        assert_eq!(pending.code, "DevicePendingApproval");
        assert_eq!(pending.category, WasmErrorCategory::Auth);
        assert_eq!(pending.recovery_action, WasmRecoveryAction::Rebind);

        let web_locks = WasmErrorPayload::from(&WasmSqliteError::web_locks_unavailable("missing"));
        assert_eq!(web_locks.code, "WebLocksUnavailable");
        assert_eq!(web_locks.category, WasmErrorCategory::Storage);
        assert_eq!(web_locks.recovery_action, WasmRecoveryAction::CheckStorage);

        let dup = WasmErrorPayload::from(&WasmSqliteError::duplicate_worker_ownership("held"));
        assert_eq!(dup.code, "DuplicateWorkerOwnership");
        assert_eq!(dup.recovery_action, WasmRecoveryAction::CloseDuplicateTabs);
    }
}

//! Shared WebSocket disconnect diagnostics, recovery classification, and bounded
//! exponential backoff for browser WASM subscription wrappers.
//!
//! Kept target-independent so unit tests run natively via `./test-native.sh` as
//! well as under `wasm32-unknown-unknown`.

use serde::Serialize;

/// Maximum automatic reconnection attempts before stopping.
pub(crate) const MAX_RECONNECT_ATTEMPTS: u32 = 10;
/// Initial reconnect backoff delay in milliseconds.
pub(crate) const BASE_RECONNECT_DELAY_MS: u32 = 1_000;
/// Maximum reconnect backoff delay cap in milliseconds.
pub(crate) const MAX_RECONNECT_DELAY_MS: u32 = 30_000;

const RECOVERY_PREFIX: &str = "catmos-recovery:";

/// Recovery category aligned with `catmos/src/lib/recovery.ts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryCategory {
    Retry,
    Reauthenticate,
    Rebind,
    Rejoin,
    AccessEnded,
}

impl RecoveryCategory {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Retry => "retry",
            Self::Reauthenticate => "reauthenticate",
            Self::Rebind => "rebind",
            Self::Rejoin => "rejoin",
            Self::AccessEnded => "access-ended",
        }
    }

    pub(crate) const fn is_retryable(self) -> bool {
        matches!(self, Self::Retry)
    }
}

/// Classify a WebSocket close or ticket failure into a stable recovery category,
/// matching `catmos/src/lib/recovery.ts`.
pub(crate) fn classify_recovery(message: &str, close_code: Option<u16>) -> RecoveryCategory {
    if let Some(rest) = message.strip_prefix(RECOVERY_PREFIX) {
        if let Some((category, _)) = rest.split_once(':') {
            match category {
                "reauthenticate" => return RecoveryCategory::Reauthenticate,
                "rebind" => return RecoveryCategory::Rebind,
                "rejoin" => return RecoveryCategory::Rejoin,
                "access-ended" => return RecoveryCategory::AccessEnded,
                "retry" => return RecoveryCategory::Retry,
                _ => {}
            }
        } else {
            match rest {
                "reauthenticate" => return RecoveryCategory::Reauthenticate,
                "rebind" => return RecoveryCategory::Rebind,
                "rejoin" => return RecoveryCategory::Rejoin,
                "access-ended" => return RecoveryCategory::AccessEnded,
                "retry" => return RecoveryCategory::Retry,
                _ => {}
            }
        }
    }

    let lower = message.to_ascii_lowercase();
    if lower.contains("401")
        || lower.contains("unauthorized")
        || lower.contains("expired")
        || lower.contains("unauthenticated")
    {
        return RecoveryCategory::Reauthenticate;
    }
    if lower.contains("access ended")
        || lower.contains("access_ended")
        || lower.contains("not a member")
        || lower.contains("not_member")
    {
        return RecoveryCategory::AccessEnded;
    }
    if lower.contains("403")
        || lower.contains("forbidden")
        || lower.contains("binding")
        || lower.contains("dpop")
        || lower.contains("signer")
    {
        return RecoveryCategory::Rebind;
    }
    if lower.contains("rejoin") || lower.contains("not joined") || lower.contains("epoch") {
        return RecoveryCategory::Rejoin;
    }

    if let Some(code) = close_code {
        match code {
            4001 | 4401 => return RecoveryCategory::Reauthenticate,
            4003 | 4403 => return RecoveryCategory::Rebind,
            4410 => return RecoveryCategory::AccessEnded,
            _ => {}
        }
    }

    RecoveryCategory::Retry
}

/// Compute bounded exponential backoff delay (`1s, 2s, 4s, 8s, 16s, 30s, ...`)
/// returning `None` once `attempt >= MAX_RECONNECT_ATTEMPTS`.
pub(crate) fn backoff_delay_ms(attempt: u32) -> Option<u32> {
    if attempt >= MAX_RECONNECT_ATTEMPTS {
        return None;
    }
    let shift = attempt.min(5);
    let delay = BASE_RECONNECT_DELAY_MS
        .saturating_mul(1u32 << shift)
        .min(MAX_RECONNECT_DELAY_MS);
    Some(delay)
}

/// Structured status object emitted to JS `on_status` callbacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WsStatusPayload {
    #[serde(rename = "type")]
    pub(crate) kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) was_clean: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) retryable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) attempt: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) retry_delay_ms: Option<u32>,
}

impl WsStatusPayload {
    pub(crate) fn simple(kind: &str) -> Self {
        Self {
            kind: kind.to_string(),
            code: None,
            reason: None,
            was_clean: None,
            category: None,
            retryable: None,
            attempt: None,
            retry_delay_ms: None,
        }
    }

    pub(crate) fn diagnostic(
        kind: &str,
        code: Option<u16>,
        reason: Option<String>,
        was_clean: Option<bool>,
        category: RecoveryCategory,
    ) -> Self {
        Self {
            kind: kind.to_string(),
            code,
            reason,
            was_clean,
            category: Some(category.as_str().to_string()),
            retryable: Some(category.is_retryable()),
            attempt: None,
            retry_delay_ms: None,
        }
    }

    pub(crate) fn reconnecting(
        code: Option<u16>,
        reason: Option<String>,
        attempt: u32,
        retry_delay_ms: u32,
    ) -> Self {
        Self {
            kind: "reconnecting".to_string(),
            code,
            reason,
            was_clean: None,
            category: Some(RecoveryCategory::Retry.as_str().to_string()),
            retryable: Some(true),
            attempt: Some(attempt),
            retry_delay_ms: Some(retry_delay_ms),
        }
    }

    pub(crate) fn exhausted(code: Option<u16>, reason: Option<String>, attempt: u32) -> Self {
        Self {
            kind: "error".to_string(),
            code,
            reason: Some(
                reason.unwrap_or_else(|| "Maximum reconnection attempts reached".to_string()),
            ),
            was_clean: None,
            category: Some(RecoveryCategory::Retry.as_str().to_string()),
            retryable: Some(false),
            attempt: Some(attempt),
            retry_delay_ms: None,
        }
    }
}

/// Pure state machine tracking explicit close, non-retryable terminal stop,
/// and bounded reconnect attempts.
#[derive(Debug, Default)]
pub(crate) struct ReconnectState {
    explicitly_closed: bool,
    permanently_stopped: bool,
    attempt: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DisconnectAction {
    /// Subscription was already closed explicitly; emit nothing and do not retry.
    Ignore,
    /// Emit diagnostic status and stop permanently without retrying.
    StopPermanent { status: WsStatusPayload },
    /// Emit diagnostic status and schedule a retry after `delay_ms`.
    ScheduleRetry {
        diagnostic: WsStatusPayload,
        reconnecting: WsStatusPayload,
        delay_ms: u32,
    },
    /// Retry budget exhausted; emit diagnostic and terminal exhausted status.
    Exhausted {
        diagnostic: WsStatusPayload,
        terminal: WsStatusPayload,
    },
}

impl ReconnectState {
    pub(crate) fn on_open(&mut self) {
        self.attempt = 0;
    }

    pub(crate) fn mark_explicit_close(&mut self) -> bool {
        if self.explicitly_closed {
            return false;
        }
        self.explicitly_closed = true;
        self.permanently_stopped = true;
        true
    }

    pub(crate) fn is_explicitly_closed(&self) -> bool {
        self.explicitly_closed
    }

    pub(crate) fn is_permanently_stopped(&self) -> bool {
        self.permanently_stopped || self.explicitly_closed
    }

    pub(crate) fn on_disconnect(
        &mut self,
        kind: &str,
        code: Option<u16>,
        reason: Option<String>,
        was_clean: Option<bool>,
    ) -> DisconnectAction {
        if self.explicitly_closed {
            return DisconnectAction::Ignore;
        }

        let display_reason = match reason {
            Some(r) if !r.trim().is_empty() => Some(r),
            _ => code.map(|c| format!("WebSocket closed ({c})")),
        };
        let reason_for_classify = display_reason.as_deref().unwrap_or("");
        let category = classify_recovery(reason_for_classify, code);
        let diagnostic =
            WsStatusPayload::diagnostic(kind, code, display_reason.clone(), was_clean, category);

        if !category.is_retryable() {
            self.permanently_stopped = true;
            return DisconnectAction::StopPermanent { status: diagnostic };
        }

        if let Some(delay_ms) = backoff_delay_ms(self.attempt) {
            self.attempt += 1;
            let reconnecting =
                WsStatusPayload::reconnecting(code, display_reason, self.attempt, delay_ms);
            DisconnectAction::ScheduleRetry {
                diagnostic,
                reconnecting,
                delay_ms,
            }
        } else {
            self.permanently_stopped = true;
            let terminal = WsStatusPayload::exhausted(code, display_reason, self.attempt);
            DisconnectAction::Exhausted {
                diagnostic,
                terminal,
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn sleep_ms(delay_ms: u32) {
    use wasm_bindgen::{JsCast, JsValue};

    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let global = js_sys::global();
        if let Ok(set_timeout) = js_sys::Reflect::get(&global, &JsValue::from_str("setTimeout")) {
            if let Ok(func) = set_timeout.dyn_into::<js_sys::Function>() {
                let _ = func.call2(&global, &resolve, &JsValue::from_f64(f64::from(delay_ms)));
                return;
            }
        }
        let _ = resolve.call0(&JsValue::NULL);
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_recovery_categories_matching_catmos_recovery_ts() {
        assert_eq!(
            classify_recovery("catmos-recovery:reauthenticate:token expired", None),
            RecoveryCategory::Reauthenticate
        );
        assert_eq!(
            classify_recovery("catmos-recovery:rebind:device revoked", None),
            RecoveryCategory::Rebind
        );
        assert_eq!(
            classify_recovery("catmos-recovery:access-ended:removed", None),
            RecoveryCategory::AccessEnded
        );
        assert_eq!(
            classify_recovery("catmos-recovery:rejoin:epoch mismatch", None),
            RecoveryCategory::Rejoin
        );
        assert_eq!(
            classify_recovery("catmos-recovery:retry:transient", None),
            RecoveryCategory::Retry
        );

        // HTTP / message heuristics
        assert_eq!(
            classify_recovery("Ticket request returned 401 Unauthorized", None),
            RecoveryCategory::Reauthenticate
        );
        assert_eq!(
            classify_recovery("Session token expired", None),
            RecoveryCategory::Reauthenticate
        );
        assert_eq!(
            classify_recovery("Ticket request returned 403 Forbidden", None),
            RecoveryCategory::Rebind
        );
        assert_eq!(
            classify_recovery("DPoP device binding invalid", None),
            RecoveryCategory::Rebind
        );
        assert_eq!(
            classify_recovery("User is not a member of conversation", None),
            RecoveryCategory::AccessEnded
        );
        assert_eq!(
            classify_recovery("Live event buffer exceeded", Some(1008)),
            RecoveryCategory::Retry
        );
        assert_eq!(
            classify_recovery("WebSocket closed (1006)", Some(1006)),
            RecoveryCategory::Retry
        );
        assert_eq!(
            classify_recovery("", Some(4401)),
            RecoveryCategory::Reauthenticate
        );
        assert_eq!(classify_recovery("", Some(4403)), RecoveryCategory::Rebind);
        assert_eq!(
            classify_recovery("", Some(4410)),
            RecoveryCategory::AccessEnded
        );
    }

    #[test]
    fn bounded_exponential_backoff_caps_at_30s_and_max_attempts() {
        let expected = [
            1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000, 30_000, 30_000, 30_000,
        ];
        for (attempt, expected_ms) in expected.iter().enumerate() {
            assert_eq!(backoff_delay_ms(attempt as u32), Some(*expected_ms));
        }
        assert_eq!(backoff_delay_ms(MAX_RECONNECT_ATTEMPTS), None);
        assert_eq!(backoff_delay_ms(MAX_RECONNECT_ATTEMPTS + 5), None);
    }

    #[test]
    fn retryable_close_and_overflow_emit_diagnostics_and_reconnect_until_open_resets() {
        let mut state = ReconnectState::default();

        // Transient 1006 network drop
        let action = state.on_disconnect(
            "disconnected",
            Some(1006),
            Some("network drop".to_string()),
            Some(false),
        );
        match action {
            DisconnectAction::ScheduleRetry {
                diagnostic,
                reconnecting,
                delay_ms,
            } => {
                assert_eq!(diagnostic.kind, "disconnected");
                assert_eq!(diagnostic.code, Some(1006));
                assert_eq!(diagnostic.reason.as_deref(), Some("network drop"));
                assert_eq!(diagnostic.was_clean, Some(false));
                assert_eq!(diagnostic.category.as_deref(), Some("retry"));
                assert_eq!(diagnostic.retryable, Some(true));
                assert_eq!(reconnecting.kind, "reconnecting");
                assert_eq!(reconnecting.attempt, Some(1));
                assert_eq!(delay_ms, 1_000);
            }
            other => panic!("expected ScheduleRetry, got {other:?}"),
        }

        // Queue overflow (1008) advances backoff to 2_000ms
        let action2 = state.on_disconnect(
            "error",
            Some(1008),
            Some("Live event buffer exceeded".to_string()),
            Some(false),
        );
        match action2 {
            DisconnectAction::ScheduleRetry {
                diagnostic,
                delay_ms,
                ..
            } => {
                assert_eq!(diagnostic.code, Some(1008));
                assert_eq!(
                    diagnostic.reason.as_deref(),
                    Some("Live event buffer exceeded")
                );
                assert_eq!(delay_ms, 2_000);
            }
            other => panic!("expected ScheduleRetry on overflow, got {other:?}"),
        }

        // Successful open resets attempt counter back to 1_000ms
        state.on_open();
        let action3 = state.on_disconnect("disconnected", Some(1006), None, Some(false));
        match action3 {
            DisconnectAction::ScheduleRetry {
                diagnostic,
                delay_ms,
                ..
            } => {
                assert_eq!(
                    diagnostic.reason.as_deref(),
                    Some("WebSocket closed (1006)")
                );
                assert_eq!(delay_ms, 1_000);
            }
            other => panic!("expected reset backoff after open, got {other:?}"),
        }
    }

    #[test]
    fn stops_retries_on_auth_binding_access_ended_and_explicit_close() {
        // Auth error stops permanently
        let mut auth_state = ReconnectState::default();
        let auth_action = auth_state.on_disconnect(
            "disconnected",
            Some(4401),
            Some("401 Unauthorized".to_string()),
            Some(true),
        );
        match auth_action {
            DisconnectAction::StopPermanent { status } => {
                assert_eq!(status.code, Some(4401));
                assert_eq!(status.category.as_deref(), Some("reauthenticate"));
                assert_eq!(status.retryable, Some(false));
            }
            other => panic!("expected StopPermanent on auth error, got {other:?}"),
        }
        assert!(auth_state.is_permanently_stopped());

        // Device-binding 403 error stops permanently
        let mut rebind_state = ReconnectState::default();
        let rebind_action = rebind_state.on_disconnect(
            "error",
            None,
            Some("Ticket request returned 403 Forbidden".to_string()),
            None,
        );
        match rebind_action {
            DisconnectAction::StopPermanent { status } => {
                assert_eq!(status.category.as_deref(), Some("rebind"));
                assert_eq!(status.retryable, Some(false));
            }
            other => panic!("expected StopPermanent on 403, got {other:?}"),
        }

        // Explicit close ignores subsequent close events and stops retries
        let mut closed_state = ReconnectState::default();
        assert!(closed_state.mark_explicit_close());
        assert!(!closed_state.mark_explicit_close());
        assert_eq!(
            closed_state.on_disconnect("disconnected", Some(1000), None, Some(true)),
            DisconnectAction::Ignore
        );
    }

    #[test]
    fn exhausts_after_max_attempts() {
        let mut state = ReconnectState::default();
        for _ in 0..MAX_RECONNECT_ATTEMPTS {
            assert!(matches!(
                state.on_disconnect("disconnected", Some(1006), None, Some(false)),
                DisconnectAction::ScheduleRetry { .. }
            ));
        }
        match state.on_disconnect("disconnected", Some(1006), None, Some(false)) {
            DisconnectAction::Exhausted { terminal, .. } => {
                assert_eq!(terminal.kind, "error");
                assert_eq!(terminal.retryable, Some(false));
                assert_eq!(terminal.attempt, Some(MAX_RECONNECT_ATTEMPTS));
            }
            other => panic!("expected Exhausted after max attempts, got {other:?}"),
        }
    }

    #[test]
    fn status_payload_serializes_structured_diagnostics() {
        let payload = WsStatusPayload::diagnostic(
            "disconnected",
            Some(1006),
            Some("network drop".to_string()),
            Some(false),
            RecoveryCategory::Retry,
        );
        let value = serde_json::to_value(&payload).unwrap();
        assert_eq!(value["type"], "disconnected");
        assert_eq!(value["code"], 1006);
        assert_eq!(value["reason"], "network drop");
        assert_eq!(value["wasClean"], false);
        assert_eq!(value["category"], "retry");
        assert_eq!(value["retryable"], true);
        assert!(value.get("attempt").is_none());
    }
}

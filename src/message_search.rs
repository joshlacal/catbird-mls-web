//! Target-independent message search filtering, text extraction, and bounded top-N ranking.
//!
//! Kept free of WASM-only dependencies so both `./test-native.sh` (`cargo test --lib`) and
//! `wasm32-unknown-unknown` execute the exact same displayability filter and bounded heap logic.

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;

use serde_json::{Map, Value};

#[cfg(target_arch = "wasm32")]
const UNDECRYPTABLE_MESSAGE_NOTICE: &str =
    catbird_mls::client::chat_wire::UNDECRYPTABLE_MESSAGE_NOTICE;
#[cfg(not(target_arch = "wasm32"))]
const UNDECRYPTABLE_MESSAGE_NOTICE: &str = "message.undecryptable";

#[cfg(target_arch = "wasm32")]
const UNAVAILABLE_MESSAGE_NOTICE: &str = catbird_mls::client::chat_wire::UNAVAILABLE_MESSAGE_NOTICE;
#[cfg(not(target_arch = "wasm32"))]
const UNAVAILABLE_MESSAGE_NOTICE: &str = "message.unavailable";

/// Displayable `messageType` values that correspond to navigable rows in the message timeline.
///
/// Control records (`reaction`, `adminRoster`, `adminAction`, `readReceipt`, `typing`,
/// `deliveryAck`, `recoveryRequest`, `edit`, `control`, and unknown future types) never render
/// as standalone selectable message bubbles and must be excluded before search matching.
const DISPLAYABLE_MESSAGE_TYPES: [&str; 5] = ["text", "image", "voice", "system", "event"];

fn is_displayable_payload_object(payload: &Map<String, Value>) -> bool {
    match payload.get("messageType").or_else(|| payload.get("type")) {
        None => true,
        Some(value) => value
            .as_str()
            .is_some_and(|message_type| DISPLAYABLE_MESSAGE_TYPES.contains(&message_type)),
    }
}

fn system_status_line(payload: &Map<String, Value>) -> Option<&'static str> {
    let flag = |key: &str| payload.get(key).and_then(Value::as_bool);
    if payload.get("backupPolicy").and_then(Value::as_i64) == Some(1)
        && flag("noBackup") == Some(true)
    {
        if let Some(enabled) = flag("historyBackupChange") {
            return Some(if enabled {
                "History backup turned on"
            } else {
                "History backup turned off"
            });
        }
    }
    match payload.get("text").and_then(Value::as_str)? {
        UNDECRYPTABLE_MESSAGE_NOTICE => Some("This message couldn't be decrypted on this device"),
        UNAVAILABLE_MESSAGE_NOTICE => Some("This message is no longer available"),
        _ => None,
    }
}

/// Returns `true` when `plaintext_json` represents a displayable message row that can be
/// selected and navigated to from the search palette.
#[cfg(test)]
pub(crate) fn is_displayable_message_payload(plaintext_json: &str) -> bool {
    let trimmed = plaintext_json.trim();
    if trimmed.is_empty() {
        return false;
    }
    if !trimmed.starts_with('{') {
        return true;
    }
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return true;
    };
    let Some(payload) = value.as_object() else {
        return true;
    };
    is_displayable_payload_object(payload)
}

/// Extract searchable display text from a stored `plaintext_json` payload.
///
/// Returns `None` for non-displayable control payloads (reactions, admin records, receipts,
/// typing frames, unknown types) and for displayable rows with no searchable text.
pub(crate) fn extract_searchable_message_text(plaintext_json: &str) -> Option<String> {
    let trimmed = plaintext_json.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.starts_with('{') {
        return Some(plaintext_json.to_string());
    }
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return Some(plaintext_json.to_string());
    };
    let Some(payload) = value.as_object() else {
        return Some(plaintext_json.to_string());
    };
    if !is_displayable_payload_object(payload) {
        return None;
    }

    let message_type = payload
        .get("messageType")
        .or_else(|| payload.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("text");

    if message_type == "system" {
        if let Some(status) = system_status_line(payload) {
            return Some(status.to_string());
        }
    }

    if let Some(text) = payload
        .get("text")
        .or_else(|| payload.get("content"))
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
    {
        return Some(text.to_string());
    }

    let is_audio_embed = payload
        .get("embed")
        .and_then(Value::as_object)
        .and_then(|embed| embed.get("type"))
        .and_then(Value::as_str)
        == Some("audio");
    if message_type == "voice" || is_audio_embed {
        return Some("Voice message".to_string());
    }

    None
}

/// A matched search hit ordered by `(created_at_ms, seq, message_id)` ascending so a
/// `BinaryHeap<Reverse<RankedSearchHit>>` retains only the newest `max_hits` entries.
#[derive(Debug, Clone)]
pub(crate) struct RankedSearchHit {
    pub created_at_ms: i64,
    pub seq: i64,
    pub message_id: String,
    pub conversation_id: String,
    pub conversation_name: String,
    pub sender_did: String,
    pub content: String,
}

impl RankedSearchHit {
    fn cmp_key(&self, created_at_ms: i64, seq: i64, message_id: &str) -> Ordering {
        self.created_at_ms
            .cmp(&created_at_ms)
            .then_with(|| self.seq.cmp(&seq))
            .then_with(|| self.message_id.as_str().cmp(message_id))
    }
}

impl PartialEq for RankedSearchHit {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for RankedSearchHit {}

impl Ord for RankedSearchHit {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_key(other.created_at_ms, other.seq, &other.message_id)
    }
}

impl PartialOrd for RankedSearchHit {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Bounded accumulator that retains at most `max_hits` newest matches while scanning.
pub(crate) struct TopSearchHits {
    max_hits: usize,
    heap: BinaryHeap<Reverse<RankedSearchHit>>,
}

impl TopSearchHits {
    pub(crate) fn new(max_hits: usize) -> Self {
        Self {
            max_hits,
            heap: BinaryHeap::with_capacity(max_hits),
        }
    }

    /// Returns `true` if a candidate with `(created_at_ms, seq, message_id)` would be retained.
    ///
    /// Allows callers to skip JSON decoding, lowercasing, and string cloning for rows that
    /// cannot enter the top `max_hits`.
    pub(crate) fn would_retain(&self, created_at_ms: i64, seq: i64, message_id: &str) -> bool {
        if self.max_hits == 0 {
            return false;
        }
        if self.heap.len() < self.max_hits {
            return true;
        }
        match self.heap.peek() {
            Some(Reverse(oldest)) => {
                oldest.cmp_key(created_at_ms, seq, message_id) == Ordering::Less
            }
            None => true,
        }
    }

    pub(crate) fn push(&mut self, hit: RankedSearchHit) {
        if self.max_hits == 0 {
            return;
        }
        if self.heap.len() < self.max_hits {
            self.heap.push(Reverse(hit));
            return;
        }
        if let Some(mut oldest) = self.heap.peek_mut() {
            if hit > oldest.0 {
                *oldest = Reverse(hit);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.heap.len()
    }

    pub(crate) fn into_sorted_vec(self) -> Vec<RankedSearchHit> {
        let mut hits: Vec<RankedSearchHit> =
            self.heap.into_iter().map(|Reverse(hit)| hit).collect();
        hits.sort_by(|a, b| b.cmp(a));
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_reactions_admin_records_and_hidden_control_payloads() {
        let non_displayable = [
            // Reaction addition (must NOT generate a "Reacted ... to a message" search hit)
            r#"{"version":1,"messageType":"reaction","reaction":{"action":"add","emoji":"👍","messageId":"m1"}}"#,
            // Reaction removal
            r#"{"version":1,"messageType":"reaction","reaction":{"action":"remove","emoji":"🔥","messageId":"m1"}}"#,
            // Malformed reaction
            r#"{"version":1,"messageType":"reaction","reaction":{"emoji":"🔥"}}"#,
            // Administrative records (must NOT generate "Group settings updated" hits)
            r#"{"version":1,"messageType":"adminRoster","roster":["did:plc:alice"]}"#,
            r#"{"version":1,"messageType":"adminAction","action":"promote","target":"did:plc:bob"}"#,
            // Other hidden control payloads
            r#"{"version":1,"messageType":"readReceipt","readReceipt":{"messageId":"m1"}}"#,
            r#"{"version":1,"messageType":"typing"}"#,
            r#"{"version":1,"messageType":"deliveryAck","deliveryAck":{"messageId":"m1"}}"#,
            r#"{"version":1,"messageType":"recoveryRequest","recoveryRequest":{"messageId":"m1","epoch":1,"sequenceNumber":2}}"#,
            r#"{"version":1,"messageType":"edit","edit":{"messageId":"m1","text":"updated"}}"#,
            r#"{"version":1,"messageType":"control","text":"hidden control text"}"#,
            r#"{"version":1,"messageType":"futureUnknown","text":"forward compat hidden"}"#,
        ];

        for raw in non_displayable {
            assert!(
                !is_displayable_message_payload(raw),
                "expected non-displayable payload: {raw}"
            );
            assert_eq!(
                extract_searchable_message_text(raw),
                None,
                "expected no searchable text for: {raw}"
            );
        }
    }

    #[test]
    fn preserves_displayable_text_media_system_and_malformed_fallbacks() {
        assert_eq!(
            extract_searchable_message_text(
                r#"{"version":1,"messageType":"text","text":"Launch the QUASAR beacon"}"#
            ),
            Some("Launch the QUASAR beacon".to_string())
        );
        assert_eq!(
            extract_searchable_message_text(r#"{"content":"Legacy content field"}"#),
            Some("Legacy content field".to_string())
        );
        assert_eq!(
            extract_searchable_message_text(
                r#"{"version":1,"messageType":"text","text":"Sunset caption","embed":{"type":"image","data":{"blob_id":"b1"}}}"#
            ),
            Some("Sunset caption".to_string())
        );
        assert_eq!(
            extract_searchable_message_text(
                r#"{"version":1,"messageType":"text","embed":{"type":"image","data":{"blob_id":"b1"}}}"#
            ),
            None
        );
        assert_eq!(
            extract_searchable_message_text(
                r#"{"version":1,"messageType":"text","embed":{"type":"audio","data":{"blob_id":"a1"}}}"#
            ),
            Some("Voice message".to_string())
        );
        assert_eq!(
            extract_searchable_message_text(
                r#"{"version":1,"messageType":"text","text":"Audio note caption","embed":{"type":"audio","data":{"blob_id":"a1"}}}"#
            ),
            Some("Audio note caption".to_string())
        );
        assert_eq!(
            extract_searchable_message_text(
                r#"{"version":1,"messageType":"system","backupPolicy":1,"noBackup":true,"historyBackupChange":true}"#
            ),
            Some("History backup turned on".to_string())
        );
        assert_eq!(
            extract_searchable_message_text(
                r#"{"version":1,"messageType":"system","backupPolicy":1,"noBackup":true,"historyBackupChange":false}"#
            ),
            Some("History backup turned off".to_string())
        );
        assert_eq!(
            extract_searchable_message_text(
                r#"{"version":1,"messageType":"system","text":"message.undecryptable"}"#
            ),
            Some("This message couldn't be decrypted on this device".to_string())
        );
        assert_eq!(
            extract_searchable_message_text(
                r#"{"version":1,"messageType":"system","text":"message.unavailable"}"#
            ),
            Some("This message is no longer available".to_string())
        );
        assert_eq!(
            extract_searchable_message_text(
                r#"{"version":1,"messageType":"system","text":"Alice joined the group"}"#
            ),
            Some("Alice joined the group".to_string())
        );
        assert_eq!(
            extract_searchable_message_text("{not valid json quasar fallback"),
            Some("{not valid json quasar fallback".to_string())
        );
        assert_eq!(
            extract_searchable_message_text("plain text fallback"),
            Some("plain text fallback".to_string())
        );
    }

    #[test]
    fn bounds_retained_hits_to_100_while_preserving_later_rooms_and_tied_timestamps() {
        fn push_hit(
            top: &mut TopSearchHits,
            room: &str,
            created_at_ms: i64,
            seq: i64,
            message_id: &str,
        ) {
            if top.would_retain(created_at_ms, seq, message_id) {
                top.push(RankedSearchHit {
                    created_at_ms,
                    seq,
                    message_id: message_id.to_string(),
                    conversation_id: room.to_string(),
                    conversation_name: room.to_string(),
                    sender_did: "did:plc:alice".to_string(),
                    content: format!("needle {message_id}"),
                });
            }
            assert!(
                top.len() <= 100,
                "retained hits must never exceed 100 while scanning"
            );
        }

        let mut top = TopSearchHits::new(100);

        // Earlier room fills the 100-hit budget with older timestamps (100_010 ..= 101_200).
        for seq in 1..=120_i64 {
            push_hit(
                &mut top,
                "room-early",
                100_000 + seq * 10,
                seq,
                &format!("early-{seq:03}"),
            );
        }
        assert_eq!(top.len(), 100);

        // Later room has newer matches AND tied timestamps (both seq ties and message_id ties).
        // Tie at 101_200 (same timestamp as early-120): higher seq wins, then higher message_id.
        push_hit(&mut top, "room-late", 101_200, 125, "late-tie-higher-seq");
        push_hit(&mut top, "room-late", 101_200, 120, "z-late-tie-higher-id");
        push_hit(&mut top, "room-late", 101_200, 120, "a-late-tie-lower-id");
        // Strictly newer matches from the later room.
        push_hit(&mut top, "room-late", 200_000, 1, "late-newest-a");
        push_hit(&mut top, "room-late", 200_000, 1, "late-newest-z");
        push_hit(&mut top, "room-late", 200_000, 2, "late-newest-seq2");
        // Older match in a later room must be ignored without evicting newer entries.
        push_hit(&mut top, "room-late", 50_000, 999, "late-very-old");

        assert_eq!(top.len(), 100);
        let hits = top.into_sorted_vec();
        assert_eq!(hits.len(), 100);

        // Top 6 must be the newer/higher-ranked entries from room-late and room-early in exact order.
        let top_ids: Vec<&str> = hits.iter().take(7).map(|h| h.message_id.as_str()).collect();
        assert_eq!(
            top_ids,
            vec![
                "late-newest-seq2",
                "late-newest-z",
                "late-newest-a",
                "late-tie-higher-seq",
                "z-late-tie-higher-id",
                "early-120",
                "a-late-tie-lower-id",
            ]
        );
        // 6 new entries displaced the 6 oldest of the previous 100 (early-021..=early-026).
        assert_eq!(hits[99].message_id, "early-027");

        // Verify metadata and content fields survive heap eviction/ranking intact.
        assert_eq!(hits[0].conversation_id, "room-late");
        assert_eq!(hits[0].conversation_name, "room-late");
        assert_eq!(hits[0].sender_did, "did:plc:alice");
        assert_eq!(hits[0].content, "needle late-newest-seq2");
        assert_eq!(hits[99].conversation_id, "room-early");
        assert_eq!(hits[99].conversation_name, "room-early");
        assert_eq!(hits[99].sender_did, "did:plc:alice");
        assert_eq!(hits[99].content, "needle early-027");
    }
}

//! Target-independent wire helpers for typed chat interactions (`sendTyping`,
//! `sendEdit`, `sendTombstone`, and image reply envelopes).
//!
//! Kept free of `wasm32`-only dependencies so both native `./test-native.sh` and
//! `wasm32-unknown-unknown` builds exercise the exact same validation and framing rules.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

/// Signature domain for `blue.catbird.chat.defs#typingBody` (`signedClearEphemeral1`).
pub(crate) const TYPING_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-TYPING\0";

/// Maximum UTF-8 byte length for `blue.catbird.chat.defs#editFrameBody.replacementText`.
pub(crate) const MAX_EDIT_REPLACEMENT_BYTES: usize = 16_384;

/// `account_meta` key recording a user-initiated local-only message deletion ("Delete for me")
/// so archive replay never resurrects a locally removed message.
pub(crate) fn local_deleted_message_key(conversation_id: &str, message_id: &str) -> String {
    format!(
        "local_deleted_message:{}:{}",
        conversation_id.trim().to_ascii_lowercase(),
        message_id.trim().to_ascii_lowercase()
    )
}

/// Strip `#device` fragment from a DID URL to compare verified account DIDs.
pub(crate) fn bare_account_did(did: &str) -> &str {
    let trimmed = did.trim();
    trimmed.split('#').next().unwrap_or(trimmed).trim()
}

/// Build the canonical `blue.catbird.chat.defs#editFrameBody`-backed payload JSON.
///
/// Validates non-empty target message ID and non-empty `replacementText` within the
/// lexicon 16,384-byte limit.
pub(crate) fn canonical_edit_frame_json(
    target_message_id: &str,
    target_seq: Option<u64>,
    replacement_text: &str,
) -> Result<String, String> {
    let trimmed_target = target_message_id.trim();
    if trimmed_target.is_empty() {
        return Err("targetMessageId must not be empty".to_string());
    }
    if replacement_text.trim().is_empty() {
        return Err("replacementText must not be empty".to_string());
    }
    if replacement_text.len() > MAX_EDIT_REPLACEMENT_BYTES {
        return Err(format!(
            "replacementText exceeds maximum length of {MAX_EDIT_REPLACEMENT_BYTES} bytes"
        ));
    }
    let mut target = serde_json::Map::new();
    target.insert(
        "targetMessageId".to_string(),
        Value::String(trimmed_target.to_string()),
    );
    if let Some(seq) = target_seq.filter(|s| *s >= 1) {
        target.insert("targetSeq".to_string(), Value::from(seq));
    }
    let payload = json!({
        "version": 1,
        "messageType": "edit",
        "edit": {
            "$type": "blue.catbird.chat.defs#editFrameBody",
            "target": Value::Object(target),
            "messageId": trimmed_target,
            "replacementText": replacement_text,
        }
    });
    serde_json::to_string(&payload).map_err(|e| format!("serialize edit payload: {e}"))
}

/// Build the canonical `blue.catbird.chat.defs#tombstoneFrameBody`-backed payload JSON.
pub(crate) fn canonical_tombstone_frame_json(
    target_message_id: &str,
    target_seq: Option<u64>,
) -> Result<String, String> {
    let trimmed_target = target_message_id.trim();
    if trimmed_target.is_empty() {
        return Err("targetMessageId must not be empty".to_string());
    }
    let mut target = serde_json::Map::new();
    target.insert(
        "targetMessageId".to_string(),
        Value::String(trimmed_target.to_string()),
    );
    if let Some(seq) = target_seq.filter(|s| *s >= 1) {
        target.insert("targetSeq".to_string(), Value::from(seq));
    }
    let payload = json!({
        "version": 1,
        "messageType": "tombstone",
        "tombstone": {
            "$type": "blue.catbird.chat.defs#tombstoneFrameBody",
            "target": Value::Object(target),
            "messageId": trimmed_target,
        }
    });
    serde_json::to_string(&payload).map_err(|e| format!("serialize tombstone payload: {e}"))
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MutationRowKind {
    Message {
        text: String,
    },
    Edit {
        target_message_id: String,
        target_seq: Option<u64>,
        replacement_text: String,
    },
    Tombstone {
        target_message_id: String,
        target_seq: Option<u64>,
    },
    Reaction {
        target_message_id: String,
        emoji: String,
        add: bool,
    },
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MutationRow {
    pub id: String,
    pub seq: u64,
    pub sender_did: String,
    pub kind: MutationRowKind,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedMessageState {
    pub id: String,
    pub seq: u64,
    pub sender_did: String,
    pub text: String,
    pub edited: bool,
    pub deleted: bool,
    pub reactions: BTreeMap<String, BTreeSet<String>>,
}

/// Resolve original messages with edit, tombstone, and reaction rows according to
/// `blue.catbird.chat.defs`:
/// - Only the verified bare DID that authored the original message may edit or tombstone it.
/// - Greatest valid conversation `seq` wins for edits (deterministic tie-break on `id`).
/// - A valid tombstone permanently dominates earlier and later edits, reactions, and rendering
///   regardless of arrival order.
#[allow(dead_code)]
pub(crate) fn resolve_message_mutations(rows: &[MutationRow]) -> Vec<ResolvedMessageState> {
    let mut originals: BTreeMap<String, ResolvedMessageState> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();

    for row in rows {
        if let MutationRowKind::Message { text } = &row.kind {
            let key = row.id.to_ascii_lowercase();
            if !originals.contains_key(&key) {
                order.push(key.clone());
            }
            originals.insert(
                key,
                ResolvedMessageState {
                    id: row.id.clone(),
                    seq: row.seq,
                    sender_did: row.sender_did.clone(),
                    text: text.clone(),
                    edited: false,
                    deleted: false,
                    reactions: BTreeMap::new(),
                },
            );
        }
    }

    // Pass 1: permanent tombstone dominance (author-only DID verification).
    for row in rows {
        if let MutationRowKind::Tombstone {
            target_message_id,
            target_seq,
        } = &row.kind
        {
            let key = target_message_id.trim().to_ascii_lowercase();
            if let Some(target) = originals.get_mut(&key) {
                let seq_ok = target_seq.is_none_or(|s| target.seq == 0 || s == target.seq);
                if seq_ok
                    && bare_account_did(&row.sender_did) == bare_account_did(&target.sender_did)
                {
                    target.deleted = true;
                    target.edited = false;
                    target.text.clear();
                    target.reactions.clear();
                }
            }
        }
    }

    // Pass 2: greatest-seq-wins edits for non-tombstoned messages (author-only).
    let mut winning_edit: BTreeMap<String, (u64, String, String)> = BTreeMap::new();
    for row in rows {
        if let MutationRowKind::Edit {
            target_message_id,
            target_seq,
            replacement_text,
        } = &row.kind
        {
            if replacement_text.trim().is_empty()
                || replacement_text.len() > MAX_EDIT_REPLACEMENT_BYTES
            {
                continue;
            }
            let key = target_message_id.trim().to_ascii_lowercase();
            let Some(target) = originals.get(&key) else {
                continue;
            };
            if target.deleted {
                continue;
            }
            let seq_ok = target_seq.is_none_or(|s| target.seq == 0 || s == target.seq);
            if !seq_ok || bare_account_did(&row.sender_did) != bare_account_did(&target.sender_did)
            {
                continue;
            }
            let replace = match winning_edit.get(&key) {
                None => true,
                Some((best_seq, best_id, _)) => {
                    row.seq > *best_seq || (row.seq == *best_seq && row.id > *best_id)
                }
            };
            if replace {
                winning_edit.insert(key, (row.seq, row.id.clone(), replacement_text.clone()));
            }
        }
    }
    for (key, (_, _, replacement_text)) in winning_edit {
        if let Some(target) = originals.get_mut(&key) {
            if !target.deleted {
                target.text = replacement_text;
                target.edited = true;
            }
        }
    }

    // Pass 3: reactions in seq order, suppressed on tombstoned targets.
    let mut reaction_rows: Vec<&MutationRow> = rows
        .iter()
        .filter(|r| matches!(r.kind, MutationRowKind::Reaction { .. }))
        .collect();
    reaction_rows.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.id.cmp(&b.id)));
    for row in reaction_rows {
        if let MutationRowKind::Reaction {
            target_message_id,
            emoji,
            add,
        } = &row.kind
        {
            let key = target_message_id.trim().to_ascii_lowercase();
            let Some(target) = originals.get_mut(&key) else {
                continue;
            };
            if target.deleted {
                continue;
            }
            let actor = bare_account_did(&row.sender_did).to_string();
            if *add {
                target
                    .reactions
                    .entry(emoji.clone())
                    .or_default()
                    .insert(actor);
            } else if let Some(senders) = target.reactions.get_mut(emoji) {
                senders.remove(&actor);
                if senders.is_empty() {
                    target.reactions.remove(emoji);
                }
            }
        }
    }

    order
        .into_iter()
        .filter_map(|k| originals.remove(&k))
        .collect()
}

/// Attach an optional top-level `reply` reference (`{ messageId, senderDid, preview }`)
/// onto a serialized `MLSMessagePayload` JSON object so older clients that only read
/// `text` and `embed` degrade cleanly without displaying raw JSON.
pub(crate) fn attach_optional_reply(
    payload_value: &mut Value,
    reply: Option<&Value>,
) -> Result<(), String> {
    let Some(reply_val) = reply else {
        return Ok(());
    };
    if reply_val.is_null() {
        return Ok(());
    }
    let reply_obj = reply_val
        .as_object()
        .ok_or_else(|| "reply must be a JSON object".to_string())?;
    let message_id = reply_obj
        .get("messageId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "reply.messageId must be a non-empty string".to_string())?;
    let sender_did = reply_obj
        .get("senderDid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "reply.senderDid must be a non-empty string".to_string())?;
    let preview = reply_obj
        .get("preview")
        .and_then(Value::as_str)
        .unwrap_or("");
    let obj = payload_value
        .as_object_mut()
        .ok_or_else(|| "media payload must serialize as a JSON object".to_string())?;
    obj.insert(
        "reply".to_string(),
        json!({
            "messageId": message_id,
            "senderDid": sender_did,
            "preview": preview,
        }),
    );
    Ok(())
}

/// Build the canonical `blue.catbird.chat.defs#typingBody` JSON object for
/// `CanonicalOperation::PublishTyping` (`signedClearEphemeral1`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_typing_body(
    typing_id: &str,
    actor_did: &str,
    actor_device_id: &str,
    key_id: &str,
    auth_generation: i64,
    coordinates: Value,
    is_typing: bool,
    signed_at: &str,
) -> Value {
    json!({
        "$type": "blue.catbird.chat.defs#typingBody",
        "signatureDomain": TYPING_SIGNATURE_DOMAIN,
        "typingId": typing_id,
        "actorDid": actor_did,
        "actorDeviceId": actor_device_id,
        "keyId": key_id,
        "authGeneration": auth_generation,
        "coordinates": coordinates,
        "isTyping": is_typing,
        "signedAt": signed_at,
    })
}

/// Extract fields from an inbound `blue.catbird.chat.defs#typingEvent` live-event
/// payload, preserving `expiresAt` for client-side TTL management.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn parse_typing_event_payload(event_type: &str, payload: &Value) -> Value {
    let cid = payload
        .get("conversationId")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let sender_did = payload
        .pointer("/signedTyping/body/actorDid")
        .or_else(|| payload.get("actorDid"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let is_typing = payload
        .pointer("/signedTyping/body/isTyping")
        .or_else(|| payload.get("isTyping"))
        .and_then(Value::as_bool);
    let expires_at = payload
        .get("expiresAt")
        .or_else(|| payload.pointer("/signedTyping/expiresAt"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    json!({
        "eventType": event_type,
        "conversationId": cid,
        "applied": 0u32,
        "usedInlineEntry": false,
        "typingSenderDid": sender_did,
        "isTyping": is_typing,
        "expiresAt": expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attach_optional_reply_keeps_text_and_embed_clean_for_older_clients() {
        let mut payload = json!({
            "version": 1,
            "messageType": "text",
            "text": "Look at this!",
            "embed": { "type": "image", "data": { "blob_id": "b1" } }
        });
        let reply = json!({
            "messageId": "target-1",
            "senderDid": "did:plc:alice",
            "preview": "Original message"
        });
        attach_optional_reply(&mut payload, Some(&reply)).expect("attach reply");
        assert_eq!(payload["text"], "Look at this!");
        assert_eq!(payload["embed"]["type"], "image");
        assert_eq!(payload["reply"]["messageId"], "target-1");
        assert_eq!(payload["reply"]["senderDid"], "did:plc:alice");
        assert_eq!(payload["reply"]["preview"], "Original message");

        // Missing required fields are rejected.
        let invalid = json!({ "messageId": "", "senderDid": "did:plc:alice" });
        assert!(attach_optional_reply(&mut payload, Some(&invalid)).is_err());
    }

    #[test]
    fn build_typing_body_matches_signed_clear_ephemeral_schema() {
        let coords = json!({
            "conversationId": "11111111-1111-4111-8111-111111111111",
            "generation": 0,
            "stateVersion": 1,
            "groupId": { "$bytes": "AQID" },
            "epoch": 0,
            "groupContextHash": { "$bytes": "AQID" },
            "confirmationTag": { "$bytes": "AQID" },
            "lifecycle": "active"
        });
        let body = build_typing_body(
            "22222222-2222-4222-8222-222222222222",
            "did:plc:alice",
            "33333333-3333-4333-8333-333333333333",
            "key-id-1",
            1,
            coords.clone(),
            true,
            "2026-12-27T12:00:00.000Z",
        );
        assert_eq!(body["$type"], "blue.catbird.chat.defs#typingBody");
        assert_eq!(body["signatureDomain"], "CATBIRD-CHAT-TYPING\0");
        assert_eq!(body["typingId"], "22222222-2222-4222-8222-222222222222");
        assert_eq!(body["actorDid"], "did:plc:alice");
        assert_eq!(
            body["actorDeviceId"],
            "33333333-3333-4333-8333-333333333333"
        );
        assert_eq!(body["keyId"], "key-id-1");
        assert_eq!(body["authGeneration"], 1);
        assert_eq!(body["coordinates"], coords);
        assert_eq!(body["isTyping"], true);
        assert_eq!(body["signedAt"], "2026-12-27T12:00:00.000Z");
    }

    #[test]
    fn canonical_edit_frame_validates_target_and_length() {
        let target_id = "032abf74-1111-4222-8333-444455556666";
        let encoded = canonical_edit_frame_json(target_id, Some(42), "Fixed typo").unwrap();
        let parsed: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["messageType"], "edit");
        assert!(parsed.get("text").is_none());
        assert_eq!(
            parsed["edit"]["$type"],
            "blue.catbird.chat.defs#editFrameBody"
        );
        assert_eq!(parsed["edit"]["target"]["targetMessageId"], target_id);
        assert_eq!(parsed["edit"]["target"]["targetSeq"], 42);
        assert_eq!(parsed["edit"]["replacementText"], "Fixed typo");

        assert!(canonical_edit_frame_json("   ", Some(1), "hi").is_err());
        assert!(canonical_edit_frame_json(target_id, Some(1), "   ").is_err());
        let max_ok = "a".repeat(MAX_EDIT_REPLACEMENT_BYTES);
        assert!(canonical_edit_frame_json(target_id, None, &max_ok).is_ok());
        let too_long = "a".repeat(MAX_EDIT_REPLACEMENT_BYTES + 1);
        assert!(canonical_edit_frame_json(target_id, None, &too_long).is_err());
    }

    #[test]
    fn canonical_tombstone_frame_validates_target() {
        let target_id = "032abf74-1111-4222-8333-444455556666";
        let encoded = canonical_tombstone_frame_json(target_id, Some(7)).unwrap();
        let parsed: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["messageType"], "tombstone");
        assert!(parsed.get("text").is_none());
        assert_eq!(
            parsed["tombstone"]["$type"],
            "blue.catbird.chat.defs#tombstoneFrameBody"
        );
        assert_eq!(parsed["tombstone"]["target"]["targetMessageId"], target_id);
        assert_eq!(parsed["tombstone"]["target"]["targetSeq"], 7);
        assert!(canonical_tombstone_frame_json("", Some(1)).is_err());
    }

    #[test]
    fn resolve_mutations_enforces_author_only_and_greatest_seq_wins() {
        let rows = vec![
            MutationRow {
                id: "m1".to_string(),
                seq: 1,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Message {
                    text: "original".to_string(),
                },
            },
            // Non-author edit with higher seq must be ignored.
            MutationRow {
                id: "e-spoof".to_string(),
                seq: 99,
                sender_did: "did:plc:mallory#dev1".to_string(),
                kind: MutationRowKind::Edit {
                    target_message_id: "m1".to_string(),
                    target_seq: Some(1),
                    replacement_text: "hijacked".to_string(),
                },
            },
            // Author edit arriving out of order (seq 5 before seq 3).
            MutationRow {
                id: "e-newer".to_string(),
                seq: 5,
                sender_did: "did:plc:alice#dev2".to_string(),
                kind: MutationRowKind::Edit {
                    target_message_id: "m1".to_string(),
                    target_seq: Some(1),
                    replacement_text: "second edit".to_string(),
                },
            },
            MutationRow {
                id: "e-older".to_string(),
                seq: 3,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Edit {
                    target_message_id: "m1".to_string(),
                    target_seq: Some(1),
                    replacement_text: "first edit".to_string(),
                },
            },
        ];

        let resolved = resolve_message_mutations(&rows);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].text, "second edit");
        assert!(resolved[0].edited);
        assert!(!resolved[0].deleted);
    }

    #[test]
    fn resolve_mutations_enforces_tombstone_dominance_and_author_check() {
        let rows = vec![
            MutationRow {
                id: "m1".to_string(),
                seq: 1,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Message {
                    text: "hello".to_string(),
                },
            },
            // Non-author tombstone must be ignored.
            MutationRow {
                id: "t-spoof".to_string(),
                seq: 2,
                sender_did: "did:plc:mallory#dev1".to_string(),
                kind: MutationRowKind::Tombstone {
                    target_message_id: "m1".to_string(),
                    target_seq: Some(1),
                },
            },
            MutationRow {
                id: "r1".to_string(),
                seq: 3,
                sender_did: "did:plc:bob#dev1".to_string(),
                kind: MutationRowKind::Reaction {
                    target_message_id: "m1".to_string(),
                    emoji: "👍".to_string(),
                    add: true,
                },
            },
        ];
        let before_tombstone = resolve_message_mutations(&rows);
        assert!(!before_tombstone[0].deleted);
        assert_eq!(before_tombstone[0].text, "hello");
        assert!(before_tombstone[0].reactions.contains_key("👍"));

        // Valid author tombstone dominates earlier reactions AND later edits/reactions.
        let mut with_tombstone = rows;
        with_tombstone.push(MutationRow {
            id: "t-author".to_string(),
            seq: 4,
            sender_did: "did:plc:alice#dev2".to_string(),
            kind: MutationRowKind::Tombstone {
                target_message_id: "m1".to_string(),
                target_seq: Some(1),
            },
        });
        with_tombstone.push(MutationRow {
            id: "e-after".to_string(),
            seq: 10,
            sender_did: "did:plc:alice#dev1".to_string(),
            kind: MutationRowKind::Edit {
                target_message_id: "m1".to_string(),
                target_seq: Some(1),
                replacement_text: "attempt to restore".to_string(),
            },
        });
        with_tombstone.push(MutationRow {
            id: "r-after".to_string(),
            seq: 11,
            sender_did: "did:plc:carol#dev1".to_string(),
            kind: MutationRowKind::Reaction {
                target_message_id: "m1".to_string(),
                emoji: "❤️".to_string(),
                add: true,
            },
        });

        let after_tombstone = resolve_message_mutations(&with_tombstone);
        assert!(after_tombstone[0].deleted);
        assert!(!after_tombstone[0].edited);
        assert!(after_tombstone[0].text.is_empty());
        assert!(after_tombstone[0].reactions.is_empty());
    }

    #[test]
    fn local_deleted_message_key_normalizes_ids() {
        assert_eq!(
            local_deleted_message_key("  ABC-123  ", "  DEF-456 "),
            "local_deleted_message:abc-123:def-456"
        );
    }

    #[test]
    fn parse_typing_event_payload_extracts_expires_at_and_sender_fields() {
        let payload = json!({
            "$type": "blue.catbird.chat.defs#typingEvent",
            "typingId": "22222222-2222-4222-8222-222222222222",
            "conversationId": "11111111-1111-4111-8111-111111111111",
            "actorDid": "did:plc:alice",
            "actorDeviceId": "33333333-3333-4333-8333-333333333333",
            "isTyping": true,
            "expiresAt": "2026-12-28T12:00:08.000Z"
        });
        let outcome = parse_typing_event_payload("blue.catbird.chat.defs#typingEvent", &payload);
        assert_eq!(outcome["eventType"], "blue.catbird.chat.defs#typingEvent");
        assert_eq!(
            outcome["conversationId"],
            "11111111-1111-4111-8111-111111111111"
        );
        assert_eq!(outcome["applied"], 0);
        assert_eq!(outcome["usedInlineEntry"], false);
        assert_eq!(outcome["typingSenderDid"], "did:plc:alice");
        assert_eq!(outcome["isTyping"], true);
        assert_eq!(outcome["expiresAt"], "2026-12-28T12:00:08.000Z");
    }

    #[test]
    fn parse_typing_event_payload_handles_nested_signed_typing_and_missing_expires_at() {
        let payload = json!({
            "$type": "blue.catbird.chat.defs#typingEvent",
            "conversationId": "11111111-1111-4111-8111-111111111111",
            "signedTyping": {
                "body": {
                    "actorDid": "did:plc:bob",
                    "isTyping": false
                }
            }
        });
        let outcome = parse_typing_event_payload("blue.catbird.chat.defs#typingEvent", &payload);
        assert_eq!(outcome["typingSenderDid"], "did:plc:bob");
        assert_eq!(outcome["isTyping"], false);
        assert!(outcome["expiresAt"].is_null());
    }
}

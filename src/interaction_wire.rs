//! Target-independent wire helpers for typed chat interactions (`sendReaction`,
//! `sendTyping`, image reply envelopes, and structured payload pass-through).
//!
//! Kept free of `wasm32`-only dependencies so both native `./test-native.sh` and
//! `wasm32-unknown-unknown` builds exercise the exact same validation and framing rules.

use serde_json::{json, Value};

/// Signature domain for `blue.catbird.chat.defs#typingBody` (`signedClearEphemeral1`).
pub(crate) const TYPING_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-TYPING\0";

/// Recognized canonical `MLSMessagePayload.messageType` discriminators that must
/// pass through `canonical_labyrinth_frame_for_text` without wrapping in `{"text": ...}`.
pub(crate) fn is_recognized_structured_message_type(message_type: Option<&str>) -> bool {
    matches!(
        message_type,
        Some(
            "text"
                | "reaction"
                | "readReceipt"
                | "typing"
                | "adminRoster"
                | "adminAction"
                | "system"
                | "deliveryAck"
                | "recoveryRequest"
                | "edit"
        )
    )
}

/// Returns `true` when `value` is a structured chat JSON object that should pass
/// through directly to `chat_wire::canonical_labyrinth_frame_json` rather than
/// being wrapped as literal text (`{"text": input}`).
pub(crate) fn should_pass_through_structured_json(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    obj.get("text").and_then(Value::as_str).is_some()
        || is_recognized_structured_message_type(obj.get("messageType").and_then(Value::as_str))
}

/// Validate and normalize reaction action strings (`"add"` | `"remove"`).
pub(crate) fn normalize_reaction_action(action: &str) -> Result<&'static str, String> {
    match action.trim().to_ascii_lowercase().as_str() {
        "add" => Ok("add"),
        "remove" => Ok("remove"),
        other => Err(format!("unsupported reaction action: {other}")),
    }
}

/// Validate reaction inputs and build a canonical `MLSMessagePayload::reaction`-compatible
/// JSON string (`version: 1`, `messageType: "reaction"`, no outer `text` wrapper).
pub(crate) fn build_reaction_payload_json(
    target_message_id: &str,
    emoji: &str,
    action: &str,
) -> Result<String, String> {
    let target = target_message_id.trim();
    if target.is_empty() {
        return Err("targetMessageId must not be empty".to_string());
    }
    let trimmed_emoji = emoji.trim();
    if trimmed_emoji.is_empty() {
        return Err("emoji must not be empty".to_string());
    }
    let normalized_action = normalize_reaction_action(action)?;
    let value = json!({
        "version": 1,
        "messageType": "reaction",
        "reaction": {
            "messageId": target,
            "emoji": trimmed_emoji,
            "action": normalized_action,
        }
    });
    serde_json::to_string(&value).map_err(|e| format!("serialize reaction payload: {e}"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn structured_json_pass_through_recognizes_reaction_and_control_types() {
        let reaction_no_version = json!({
            "messageType": "reaction",
            "reaction": { "messageId": "m-1", "emoji": "👍", "action": "add" }
        });
        assert!(should_pass_through_structured_json(&reaction_no_version));

        let reaction_v1 = json!({
            "version": 1,
            "messageType": "reaction",
            "reaction": { "messageId": "m-1", "emoji": "👍", "action": "remove" }
        });
        assert!(should_pass_through_structured_json(&reaction_v1));

        let read_receipt = json!({ "version": 1, "messageType": "readReceipt" });
        assert!(should_pass_through_structured_json(&read_receipt));

        let text_obj = json!({ "text": "hello", "noBackup": true });
        assert!(should_pass_through_structured_json(&text_obj));

        // Arbitrary user-typed JSON without `text` or recognized `messageType` must still wrap.
        let arbitrary = json!({ "foo": "bar", "count": 3 });
        assert!(!should_pass_through_structured_json(&arbitrary));

        let unknown_type = json!({ "messageType": "notACanonicalType" });
        assert!(!should_pass_through_structured_json(&unknown_type));
    }

    #[test]
    fn build_reaction_payload_json_emits_canonical_frame_without_text_wrapper() {
        let raw = build_reaction_payload_json("msg-123", "🔥", "add").expect("valid reaction");
        let parsed: Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["messageType"], "reaction");
        assert!(parsed.get("text").is_none());
        assert_eq!(parsed["reaction"]["messageId"], "msg-123");
        assert_eq!(parsed["reaction"]["emoji"], "🔥");
        assert_eq!(parsed["reaction"]["action"], "add");

        let removed =
            build_reaction_payload_json("msg-123", "🔥", "remove").expect("valid remove reaction");
        let removed_parsed: Value = serde_json::from_str(&removed).expect("valid json");
        assert_eq!(removed_parsed["reaction"]["action"], "remove");

        assert!(build_reaction_payload_json("", "🔥", "add").is_err());
        assert!(build_reaction_payload_json("msg-123", "   ", "add").is_err());
        assert!(build_reaction_payload_json("msg-123", "🔥", "toggle").is_err());
    }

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
}

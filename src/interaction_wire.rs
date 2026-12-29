//! Target-independent wire helpers for typed chat interactions (`sendTyping`
//! and image reply envelopes).
//!
//! Kept free of `wasm32`-only dependencies so both native `./test-native.sh` and
//! `wasm32-unknown-unknown` builds exercise the exact same validation and framing rules.

use serde_json::{json, Value};

/// Signature domain for `blue.catbird.chat.defs#typingBody` (`signedClearEphemeral1`).
pub(crate) const TYPING_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-TYPING\0";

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

/// Parameters for building a canonical `blue.catbird.chat.defs#typingBody` payload.
pub(crate) struct TypingBodyParams<'a> {
    pub typing_id: &'a str,
    pub actor_did: &'a str,
    pub actor_device_id: &'a str,
    pub key_id: &'a str,
    pub auth_generation: i64,
    pub coordinates: Value,
    pub is_typing: bool,
    pub signed_at: &'a str,
}

/// Build the canonical `blue.catbird.chat.defs#typingBody` JSON object for
/// `CanonicalOperation::PublishTyping` (`signedClearEphemeral1`).
pub(crate) fn build_typing_body(params: TypingBodyParams<'_>) -> Value {
    json!({
        "$type": "blue.catbird.chat.defs#typingBody",
        "signatureDomain": TYPING_SIGNATURE_DOMAIN,
        "typingId": params.typing_id,
        "actorDid": params.actor_did,
        "actorDeviceId": params.actor_device_id,
        "keyId": params.key_id,
        "authGeneration": params.auth_generation,
        "coordinates": params.coordinates,
        "isTyping": params.is_typing,
        "signedAt": params.signed_at,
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
        let body = build_typing_body(TypingBodyParams {
            typing_id: "22222222-2222-4222-8222-222222222222",
            actor_did: "did:plc:alice",
            actor_device_id: "33333333-3333-4333-8333-333333333333",
            key_id: "key-id-1",
            auth_generation: 1,
            coordinates: coords.clone(),
            is_typing: true,
            signed_at: "2026-12-27T12:00:00.000Z",
        });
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

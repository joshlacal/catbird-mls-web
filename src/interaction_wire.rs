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

//! Browser adapter for the same two-map subscription frames consumed by the native client.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use petrel_core::{
    subscription::{decode_frame_with, SubscriptionFrame},
    Value as WireValue,
};
use serde_json::{json, Value};

use crate::wasm_error::{WasmErrorCategory, WasmErrorPayload, WasmRecoveryAction};

// Keep the browser's JSON ingestion bound on both the wire frame and its projection.
pub(super) const MAX_FRAME_BYTES: usize = 64 * 1024;

pub(super) fn invalid_frame() -> WasmErrorPayload {
    WasmErrorPayload::new(
        "InvalidLiveEventFrame",
        WasmErrorCategory::Protocol,
        WasmRecoveryAction::None,
        false,
        None,
        "Invalid live subscription frame",
    )
}

pub(super) fn decode(bytes: &[u8]) -> Result<Option<String>, WasmErrorPayload> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        return Err(invalid_frame());
    }
    // As on native, a JSON object carried in a binary message still uses the JSON path.
    if bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{') {
        return std::str::from_utf8(bytes)
            .map(|s| Some(s.to_owned()))
            .map_err(|_| invalid_frame());
    }

    match decode_frame_with(bytes, Some("blue.catbird.chat.defs")).map_err(|_| invalid_frame())? {
        SubscriptionFrame::UnknownOperation { .. } => Ok(None),
        SubscriptionFrame::Error { .. } => Err(WasmErrorPayload::new(
            "SubscriptionStreamError",
            WasmErrorCategory::Network,
            WasmRecoveryAction::Retry,
            true,
            None,
            "Subscription ended. Reconnect with a fresh ticket.",
        )),
        SubscriptionFrame::Message {
            message_type,
            payload,
            ..
        } => {
            let mut frame = match message_type.as_str() {
                "blue.catbird.chat.defs#info" | "blue.catbird.chat.subscribeEvents#info" => {
                    return Ok(None)
                }
                "blue.catbird.chat.defs#eventEnvelope" | "blue.catbird.chat.defs#typingEvent" => {
                    project(&payload, 0)?
                }
                _ => return Err(invalid_frame()),
            };
            if message_type == "blue.catbird.chat.defs#eventEnvelope" {
                let tag = frame
                    .pointer_mut("/payload/$type")
                    .ok_or_else(invalid_frame)?;
                let raw = tag
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(invalid_frame)?;
                if raw.starts_with('#') {
                    *tag = Value::String(format!("blue.catbird.chat.defs{raw}"));
                }
            }
            let json = serde_json::to_string(&frame).map_err(|_| invalid_frame())?;
            if json.len() > MAX_FRAME_BYTES {
                return Err(invalid_frame());
            }
            Ok(Some(json))
        }
    }
}

// Match catbird-mls client/live_sync.rs::petrel_value_to_chat_json. That helper is private
// to the native client. Generic Petrel JSON uses unpadded bytes, while the chat entry
// reader requires standard padded base64, including in nested signed entries and receipts.
fn project(value: &WireValue, depth: usize) -> Result<Value, WasmErrorPayload> {
    if depth > 64 {
        return Err(invalid_frame());
    }
    match value {
        WireValue::Null => Ok(Value::Null),
        WireValue::Bool(v) => Ok(Value::Bool(*v)),
        WireValue::Integer(v) => Ok(Value::Number((*v).into())),
        WireValue::String(v) => Ok(Value::String(v.clone())),
        WireValue::Bytes(v) => Ok(json!({ "$bytes": STANDARD.encode(v) })),
        WireValue::Link(v) => Ok(json!({ "$link": v.to_string() })),
        WireValue::Array(items) => items
            .iter()
            .map(|item| project(item, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        WireValue::Object(fields) => {
            if fields.len() == 1 && (fields.contains_key("$bytes") || fields.contains_key("$link"))
            {
                return Err(invalid_frame());
            }
            let mut out = serde_json::Map::with_capacity(fields.len());
            for (key, item) in fields.iter() {
                out.insert(key.clone(), project(item, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
        WireValue::Float(_) => Err(invalid_frame()),
    }
}

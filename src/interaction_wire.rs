//! Target-independent wire helpers for typed chat interactions (`sendTyping`,
//! `sendEdit`, `sendTombstone`, and image reply envelopes).
//!
//! Kept free of `wasm32`-only dependencies so both native `./test-native.sh` and
//! `wasm32-unknown-unknown` builds exercise the exact same validation and framing rules.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Value};
use uuid::Uuid;

/// Signature domain for `blue.catbird.chat.defs#typingBody` (`signedClearEphemeral1`).
pub(crate) const TYPING_SIGNATURE_DOMAIN: &str = "CATBIRD-CHAT-TYPING\0";

/// Maximum UTF-8 byte length for `blue.catbird.chat.defs#editFrameBody.replacementText`.
pub(crate) const MAX_EDIT_REPLACEMENT_BYTES: usize = 16_384;

/// Maximum safe integer sequence for `blue.catbird.chat.defs#messageTarget.targetSeq` (`2^53 - 1`).
pub(crate) const MAX_SAFE_TARGET_SEQ: u64 = 9_007_199_254_740_991;

/// Typed errors returned when validating or building `blue.catbird.chat.defs#messageTarget`-backed
/// interaction frames (`editFrameBody`, `tombstoneFrameBody`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum InteractionFrameError {
    #[error("targetMessageId must not be empty")]
    EmptyTargetMessageId,
    #[error("targetMessageId must be a valid UUID (16 identifier bytes): {0}")]
    InvalidTargetMessageId(String),
    #[error("targetSeq is required (expected 1..={MAX_SAFE_TARGET_SEQ})")]
    MissingTargetSeq,
    #[error("targetSeq {0} is out of range (expected 1..={MAX_SAFE_TARGET_SEQ})")]
    TargetSeqOutOfRange(u64),
    #[error("replacementText must not be empty")]
    EmptyReplacementText,
    #[error("replacementText exceeds maximum length of {max} bytes (got {len})")]
    ReplacementTextTooLong { len: usize, max: usize },
    #[error("unavailable target: {0}")]
    UnavailableTarget(String),
    #[error("serialize interaction frame: {0}")]
    Serialize(String),
}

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

/// Parse a target message ID string into a 16-byte UUID for `blue.catbird.chat.defs#identifierBytes`.
pub(crate) fn parse_target_message_uuid(
    target_message_id: &str,
) -> Result<Uuid, InteractionFrameError> {
    let trimmed = target_message_id.trim();
    if trimmed.is_empty() {
        return Err(InteractionFrameError::EmptyTargetMessageId);
    }
    Uuid::parse_str(trimmed)
        .map_err(|_| InteractionFrameError::InvalidTargetMessageId(trimmed.to_string()))
}

/// Validate `blue.catbird.chat.defs#messageTarget.targetSeq` (`1..=9007199254740991`).
pub(crate) fn validate_target_seq(target_seq: Option<u64>) -> Result<u64, InteractionFrameError> {
    let seq = target_seq.ok_or(InteractionFrameError::MissingTargetSeq)?;
    if seq == 0 || seq > MAX_SAFE_TARGET_SEQ {
        return Err(InteractionFrameError::TargetSeqOutOfRange(seq));
    }
    Ok(seq)
}

/// Encode a 16-byte UUID as ATProto JSON `#identifierBytes` (`{ "$bytes": "<base64>" }`).
pub(crate) fn encode_identifier_bytes(uuid: &Uuid) -> Value {
    json!({ "$bytes": STANDARD.encode(uuid.as_bytes()) })
}

/// Decode ATProto JSON `#identifierBytes` (`{ "$bytes": "<base64>" }` of exact 16 UUID bytes)
/// into its canonical lowercase hyphenated UUID string.
pub(crate) fn decode_identifier_bytes(value: &Value) -> Result<String, InteractionFrameError> {
    let obj = value.as_object().ok_or_else(|| {
        InteractionFrameError::InvalidTargetMessageId(
            "expected ATProto $bytes object for #identifierBytes".to_string(),
        )
    })?;
    if obj.len() != 1 {
        return Err(InteractionFrameError::InvalidTargetMessageId(
            "$bytes object must contain only the $bytes key".to_string(),
        ));
    }
    let encoded = obj.get("$bytes").and_then(Value::as_str).ok_or_else(|| {
        InteractionFrameError::InvalidTargetMessageId(
            "missing string $bytes field for #identifierBytes".to_string(),
        )
    })?;
    let bytes = STANDARD
        .decode(encoded)
        .or_else(|_| STANDARD_NO_PAD.decode(encoded))
        .or_else(|_| URL_SAFE.decode(encoded))
        .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
        .map_err(|_| {
            InteractionFrameError::InvalidTargetMessageId("invalid base64 in $bytes".to_string())
        })?;
    let raw: [u8; 16] = bytes.try_into().map_err(|v: Vec<u8>| {
        InteractionFrameError::InvalidTargetMessageId(format!(
            "expected 16 identifier bytes, got {}",
            v.len()
        ))
    })?;
    Ok(Uuid::from_bytes(raw).hyphenated().to_string())
}

fn build_message_target(
    target_message_id: &str,
    target_seq: Option<u64>,
) -> Result<Value, InteractionFrameError> {
    let uuid = parse_target_message_uuid(target_message_id)?;
    let seq = validate_target_seq(target_seq)?;
    Ok(json!({
        "targetSeq": seq,
        "targetMessageId": encode_identifier_bytes(&uuid),
    }))
}

/// Returns `true` when `plaintext_json` represents an original message-body entry rather than
/// a mutation/control frame (`edit`, `tombstone`, `reaction`, `readState`, etc.).
pub(crate) fn is_original_message_body(plaintext_json: &str) -> bool {
    const ORIGINAL_TYPES: [&str; 5] = ["text", "image", "voice", "system", "event"];
    let trimmed = plaintext_json.trim();
    if trimmed.is_empty() {
        return false;
    }
    if !trimmed.starts_with('{') {
        return true;
    }
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
        return true;
    };
    let message_type = obj
        .get("messageType")
        .or_else(|| obj.get("type"))
        .and_then(Value::as_str);
    match message_type {
        None => true,
        Some(ty) => ORIGINAL_TYPES.contains(&ty),
    }
}

/// Build the canonical `blue.catbird.chat.defs#editFrameBody`-backed payload JSON.
///
/// Validates `targetMessageId` as a 16-byte UUID (`#identifierBytes`), `targetSeq` in
/// `1..=9007199254740991`, and non-empty `replacementText` within the lexicon 16,384-byte limit.
pub(crate) fn canonical_edit_frame_json(
    target_message_id: &str,
    target_seq: Option<u64>,
    replacement_text: &str,
) -> Result<String, InteractionFrameError> {
    let target = build_message_target(target_message_id, target_seq)?;
    if replacement_text.trim().is_empty() {
        return Err(InteractionFrameError::EmptyReplacementText);
    }
    if replacement_text.len() > MAX_EDIT_REPLACEMENT_BYTES {
        return Err(InteractionFrameError::ReplacementTextTooLong {
            len: replacement_text.len(),
            max: MAX_EDIT_REPLACEMENT_BYTES,
        });
    }
    let payload = json!({
        "version": 1,
        "messageType": "edit",
        "edit": {
            "$type": "blue.catbird.chat.defs#editFrameBody",
            "target": target,
            "replacementText": replacement_text,
        }
    });
    serde_json::to_string(&payload).map_err(|e| InteractionFrameError::Serialize(e.to_string()))
}

/// Build the canonical `blue.catbird.chat.defs#tombstoneFrameBody`-backed payload JSON.
///
/// Validates `targetMessageId` as a 16-byte UUID (`#identifierBytes`) and `targetSeq` in
/// `1..=9007199254740991`.
pub(crate) fn canonical_tombstone_frame_json(
    target_message_id: &str,
    target_seq: Option<u64>,
) -> Result<String, InteractionFrameError> {
    let target = build_message_target(target_message_id, target_seq)?;
    let payload = json!({
        "version": 1,
        "messageType": "tombstone",
        "tombstone": {
            "$type": "blue.catbird.chat.defs#tombstoneFrameBody",
            "target": target,
        }
    });
    serde_json::to_string(&payload).map_err(|e| InteractionFrameError::Serialize(e.to_string()))
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MutationRow {
    pub id: String,
    pub seq: u64,
    pub sender_did: String,
    pub kind: MutationRowKind,
}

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

fn is_valid_safe_seq(seq: u64) -> bool {
    (1..=MAX_SAFE_TARGET_SEQ).contains(&seq)
}

fn parse_positive_safe_seq(value: Option<&Value>) -> Option<u64> {
    value?.as_u64().filter(|&s| is_valid_safe_seq(s))
}

fn parse_target_id_value(value: Option<&Value>) -> Option<String> {
    let val = value?;
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_ascii_lowercase());
        }
        return None;
    }
    decode_identifier_bytes(val).ok()
}

fn parse_target_ref_from_body(
    body: &serde_json::Map<String, Value>,
    expected_type: &str,
) -> Option<(String, u64)> {
    if let Some(type_val) = body.get("$type") {
        // Typed lexicon frames (`blue.catbird.chat.defs#editFrameBody` / `#tombstoneFrameBody`)
        // must match the expected `$type`, carry a `target` object with `#identifierBytes`
        // (16-byte UUID `$bytes` object), and a positive safe `targetSeq`.
        if type_val.as_str() != Some(expected_type) {
            return None;
        }
        let target = body.get("target")?.as_object()?;
        let mid = decode_identifier_bytes(target.get("targetMessageId")?).ok()?;
        let seq = parse_positive_safe_seq(target.get("targetSeq"))?;
        return Some((mid, seq));
    }

    if let Some(target_val) = body.get("target") {
        let target = target_val.as_object()?;
        let mid = parse_target_id_value(
            target
                .get("targetMessageId")
                .or_else(|| target.get("target_message_id"))
                .or_else(|| target.get("messageId"))
                .or_else(|| target.get("message_id")),
        )?;
        let seq = parse_positive_safe_seq(
            target
                .get("targetSeq")
                .or_else(|| target.get("target_seq"))
                .or_else(|| target.get("seq")),
        )?;
        return Some((mid, seq));
    }

    let mid = parse_target_id_value(
        body.get("targetMessageId")
            .or_else(|| body.get("target_message_id"))
            .or_else(|| body.get("messageId"))
            .or_else(|| body.get("message_id")),
    )?;
    let seq = parse_positive_safe_seq(body.get("targetSeq").or_else(|| body.get("target_seq")))?;
    Some((mid, seq))
}

fn is_valid_mutation_target(
    mutation_row: &MutationRow,
    target: &ResolvedMessageState,
    target_seq: Option<u64>,
) -> bool {
    let Some(expected_seq) = target_seq else {
        return false;
    };
    if !is_valid_safe_seq(expected_seq)
        || !is_valid_safe_seq(target.seq)
        || !is_valid_safe_seq(mutation_row.seq)
    {
        return false;
    }
    // Target sequence must match the original's positive safe sequence and be strictly earlier
    // than the edit or tombstone mutation's sequence.
    if expected_seq != target.seq || target.seq >= mutation_row.seq {
        return false;
    }
    bare_account_did(&mutation_row.sender_did) == bare_account_did(&target.sender_did)
}

/// Returns `true` when `labyrinth_frame_json` is a schema-valid top-level structured `edit` or
/// `tombstone` frame (version 1, no top-level `text`, valid `#editFrameBody` /
/// `#tombstoneFrameBody` target and replacement bounds). Normal text that happens to look like
/// JSON is wrapped with top-level `text` and returns `false`.
pub(crate) fn is_structured_mutation_frame(labyrinth_frame_json: &str) -> bool {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(labyrinth_frame_json.trim()) else {
        return false;
    };
    if obj.get("version").and_then(Value::as_u64) != Some(1) || obj.contains_key("text") {
        return false;
    }
    match obj.get("messageType").and_then(Value::as_str) {
        Some("edit") => {
            let Some(edit) = obj.get("edit").and_then(Value::as_object) else {
                return false;
            };
            if parse_target_ref_from_body(edit, "blue.catbird.chat.defs#editFrameBody").is_none() {
                return false;
            }
            edit.get("replacementText")
                .and_then(Value::as_str)
                .is_some_and(|t| !t.trim().is_empty() && t.len() <= MAX_EDIT_REPLACEMENT_BYTES)
        }
        Some("tombstone") => {
            let Some(tombstone) = obj.get("tombstone").and_then(Value::as_object) else {
                return false;
            };
            parse_target_ref_from_body(tombstone, "blue.catbird.chat.defs#tombstoneFrameBody")
                .is_some()
        }
        _ => false,
    }
}

/// Parse a stored `MessageRow` payload into a [`MutationRow`] for [`resolve_message_mutations`].
pub(crate) fn parse_mutation_row(
    id: &str,
    seq: u64,
    sender_did: &str,
    plaintext_json: &str,
) -> Option<MutationRow> {
    let trimmed = plaintext_json.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
            let message_type = obj
                .get("messageType")
                .or_else(|| obj.get("type"))
                .and_then(Value::as_str);
            match message_type {
                Some("edit") => {
                    let edit = obj.get("edit")?.as_object()?;
                    let (target_message_id, target_seq) =
                        parse_target_ref_from_body(edit, "blue.catbird.chat.defs#editFrameBody")?;
                    let replacement_text = edit
                        .get("replacementText")
                        .or_else(|| edit.get("replacement_text"))
                        .or_else(|| edit.get("text"))
                        .and_then(Value::as_str)?;
                    if replacement_text.trim().is_empty()
                        || replacement_text.len() > MAX_EDIT_REPLACEMENT_BYTES
                    {
                        return None;
                    }
                    return Some(MutationRow {
                        id: id.to_string(),
                        seq,
                        sender_did: sender_did.to_string(),
                        kind: MutationRowKind::Edit {
                            target_message_id,
                            target_seq: Some(target_seq),
                            replacement_text: replacement_text.to_string(),
                        },
                    });
                }
                Some("tombstone") | Some("delete") => {
                    let tombstone = obj
                        .get("tombstone")
                        .or_else(|| obj.get("delete"))?
                        .as_object()?;
                    let (target_message_id, target_seq) = parse_target_ref_from_body(
                        tombstone,
                        "blue.catbird.chat.defs#tombstoneFrameBody",
                    )?;
                    return Some(MutationRow {
                        id: id.to_string(),
                        seq,
                        sender_did: sender_did.to_string(),
                        kind: MutationRowKind::Tombstone {
                            target_message_id,
                            target_seq: Some(target_seq),
                        },
                    });
                }
                Some("reaction") => {
                    let reaction = obj.get("reaction")?.as_object()?;
                    let target_message_id = parse_target_id_value(
                        reaction
                            .get("messageId")
                            .or_else(|| reaction.get("message_id")),
                    )?;
                    let emoji = reaction
                        .get("emoji")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())?
                        .to_string();
                    let add = !reaction
                        .get("action")
                        .and_then(Value::as_str)
                        .is_some_and(|a| a.eq_ignore_ascii_case("remove"));
                    return Some(MutationRow {
                        id: id.to_string(),
                        seq,
                        sender_did: sender_did.to_string(),
                        kind: MutationRowKind::Reaction {
                            target_message_id,
                            emoji,
                            add,
                        },
                    });
                }
                _ => {}
            }
        }
    }

    let text = crate::message_search::extract_searchable_message_text(plaintext_json)?;
    Some(MutationRow {
        id: id.to_string(),
        seq,
        sender_did: sender_did.to_string(),
        kind: MutationRowKind::Message { text },
    })
}

/// Resolve original messages with edit, tombstone, and reaction rows according to
/// `blue.catbird.chat.defs`:
/// - Only the verified bare DID that authored the original message may edit or tombstone it.
/// - Greatest valid conversation `seq` wins for edits (deterministic tie-break on `id`).
/// - A valid tombstone permanently dominates earlier and later edits, reactions, and rendering
///   regardless of arrival order.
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

    // Pass 1: permanent tombstone dominance (author-only DID + strict targetSeq verification).
    for row in rows {
        if let MutationRowKind::Tombstone {
            target_message_id,
            target_seq,
        } = &row.kind
        {
            let key = target_message_id.trim().to_ascii_lowercase();
            if let Some(target) = originals.get_mut(&key) {
                if is_valid_mutation_target(row, target, *target_seq) {
                    target.deleted = true;
                    target.edited = false;
                    target.text.clear();
                    target.reactions.clear();
                }
            }
        }
    }

    // Pass 2: greatest-seq-wins edits for non-tombstoned messages (author-only + strict targetSeq).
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
            if target.deleted || !is_valid_mutation_target(row, target, *target_seq) {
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

    fn assert_matches_vendored_schema(value: &Value, def_name: &str) {
        let lexicon: Value =
            serde_json::from_str(include_str!("generated/blue.catbird.chat.defs.json"))
                .expect("parse vendored blue.catbird.chat.defs.json");
        let defs = lexicon["defs"]
            .as_object()
            .expect("vendored lexicon defs object");

        fn check(value: &Value, schema: &Value, defs: &serde_json::Map<String, Value>, path: &str) {
            match schema["type"].as_str().expect("schema type") {
                "ref" => {
                    let ref_name = schema["ref"]
                        .as_str()
                        .unwrap()
                        .strip_prefix('#')
                        .expect("local ref");
                    check(value, &defs[ref_name], defs, path);
                }
                "object" => {
                    let obj = value
                        .as_object()
                        .unwrap_or_else(|| panic!("{path}: expected object, got {value}"));
                    let props = schema["properties"].as_object().expect("object properties");
                    if let Some(required) = schema.get("required").and_then(Value::as_array) {
                        for req in required {
                            let key = req.as_str().unwrap();
                            assert!(
                                obj.contains_key(key),
                                "{path}: missing required property `{key}` in {value}"
                            );
                        }
                    }
                    for (k, v) in obj {
                        if k == "$type" {
                            continue;
                        }
                        let prop_schema = props.get(k).unwrap_or_else(|| {
                            panic!("{path}: undeclared property `{k}` in {value}")
                        });
                        check(v, prop_schema, defs, &format!("{path}.{k}"));
                    }
                }
                "integer" => {
                    let n = value.as_u64().unwrap_or_else(|| {
                        panic!("{path}: expected unsigned integer, got {value}")
                    });
                    if let Some(min) = schema.get("minimum").and_then(Value::as_u64) {
                        assert!(n >= min, "{path}: {n} < minimum {min}");
                    }
                    if let Some(max) = schema.get("maximum").and_then(Value::as_u64) {
                        assert!(n <= max, "{path}: {n} > maximum {max}");
                    }
                }
                "string" => {
                    let s = value
                        .as_str()
                        .unwrap_or_else(|| panic!("{path}: expected string, got {value}"));
                    if let Some(min) = schema.get("minLength").and_then(Value::as_u64) {
                        assert!(
                            (s.len() as u64) >= min,
                            "{path}: len {} < minLength {min}",
                            s.len()
                        );
                    }
                    if let Some(max) = schema.get("maxLength").and_then(Value::as_u64) {
                        assert!(
                            (s.len() as u64) <= max,
                            "{path}: len {} > maxLength {max}",
                            s.len()
                        );
                    }
                }
                "bytes" => {
                    let decoded_uuid = decode_identifier_bytes(value)
                        .unwrap_or_else(|e| panic!("{path}: invalid bytes {value}: {e}"));
                    let raw = Uuid::parse_str(&decoded_uuid).unwrap();
                    let len = raw.as_bytes().len() as u64;
                    if let Some(min) = schema.get("minLength").and_then(Value::as_u64) {
                        assert!(len >= min, "{path}: byte len {len} < minLength {min}");
                    }
                    if let Some(max) = schema.get("maxLength").and_then(Value::as_u64) {
                        assert!(len <= max, "{path}: byte len {len} > maxLength {max}");
                    }
                }
                other => panic!("{path}: unsupported schema type {other}"),
            }
        }

        let def_schema = defs
            .get(def_name)
            .unwrap_or_else(|| panic!("missing vendored def `{def_name}`"));
        assert_eq!(
            value.get("$type").and_then(Value::as_str),
            Some(format!("blue.catbird.chat.defs#{def_name}").as_str()),
            "expected $type for {def_name}"
        );
        check(value, def_schema, defs, def_name);
    }

    #[test]
    fn canonical_edit_frame_round_trips_against_vendored_schema_and_rejects_invalid_targets() {
        let target_id = "032abf74-1111-4222-8333-444455556666";
        let expected_b64 = STANDARD.encode(Uuid::parse_str(target_id).unwrap().as_bytes());
        assert_eq!(expected_b64, "Ayq/dBERQiKDM0REVVVmZg==");

        let encoded = canonical_edit_frame_json(target_id, Some(42), "Fixed typo").unwrap();
        let parsed: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["messageType"], "edit");
        assert!(parsed.get("text").is_none());
        assert_matches_vendored_schema(&parsed["edit"], "editFrameBody");
        assert_eq!(
            parsed["edit"]["target"]["targetMessageId"],
            json!({ "$bytes": expected_b64 })
        );
        assert_eq!(parsed["edit"]["target"]["targetSeq"], 42);
        assert_eq!(parsed["edit"]["replacementText"], "Fixed typo");
        assert!(parsed["edit"].get("messageId").is_none());

        // Round-trip through parse_mutation_row.
        let row = parse_mutation_row("edit-1", 43, "did:plc:alice#dev1", &encoded)
            .expect("parse_mutation_row should decode canonical edit");
        assert_eq!(
            row.kind,
            MutationRowKind::Edit {
                target_message_id: target_id.to_string(),
                target_seq: Some(42),
                replacement_text: "Fixed typo".to_string(),
            }
        );

        // Boundary targetSeq values (1 and MAX_SAFE_TARGET_SEQ = 9007199254740991).
        for boundary_seq in [1u64, MAX_SAFE_TARGET_SEQ] {
            let ok = canonical_edit_frame_json(target_id, Some(boundary_seq), "ok").unwrap();
            let v: Value = serde_json::from_str(&ok).unwrap();
            assert_matches_vendored_schema(&v["edit"], "editFrameBody");
            assert_eq!(v["edit"]["target"]["targetSeq"], boundary_seq);
        }

        // Absent, zero, and oversized sequences must fail with typed errors.
        assert_eq!(
            canonical_edit_frame_json(target_id, None, "hi"),
            Err(InteractionFrameError::MissingTargetSeq)
        );
        assert_eq!(
            canonical_edit_frame_json(target_id, Some(0), "hi"),
            Err(InteractionFrameError::TargetSeqOutOfRange(0))
        );
        assert_eq!(
            canonical_edit_frame_json(target_id, Some(MAX_SAFE_TARGET_SEQ + 1), "hi"),
            Err(InteractionFrameError::TargetSeqOutOfRange(
                MAX_SAFE_TARGET_SEQ + 1
            ))
        );
        assert_eq!(
            canonical_edit_frame_json(target_id, Some(u64::MAX), "hi"),
            Err(InteractionFrameError::TargetSeqOutOfRange(u64::MAX))
        );

        // Empty / non-UUID targetMessageId and invalid replacementText must fail with typed errors.
        assert_eq!(
            canonical_edit_frame_json("   ", Some(1), "hi"),
            Err(InteractionFrameError::EmptyTargetMessageId)
        );
        assert!(matches!(
            canonical_edit_frame_json("not-a-uuid", Some(1), "hi"),
            Err(InteractionFrameError::InvalidTargetMessageId(_))
        ));
        assert_eq!(
            canonical_edit_frame_json(target_id, Some(1), "   "),
            Err(InteractionFrameError::EmptyReplacementText)
        );
        let max_ok = "a".repeat(MAX_EDIT_REPLACEMENT_BYTES);
        assert!(canonical_edit_frame_json(target_id, Some(1), &max_ok).is_ok());
        let too_long = "a".repeat(MAX_EDIT_REPLACEMENT_BYTES + 1);
        assert_eq!(
            canonical_edit_frame_json(target_id, Some(1), &too_long),
            Err(InteractionFrameError::ReplacementTextTooLong {
                len: MAX_EDIT_REPLACEMENT_BYTES + 1,
                max: MAX_EDIT_REPLACEMENT_BYTES,
            })
        );
    }

    #[test]
    fn canonical_tombstone_frame_round_trips_against_vendored_schema_and_rejects_invalid_targets() {
        let target_id = "032abf74-1111-4222-8333-444455556666";
        let expected_b64 = STANDARD.encode(Uuid::parse_str(target_id).unwrap().as_bytes());

        let encoded = canonical_tombstone_frame_json(target_id, Some(7)).unwrap();
        let parsed: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["messageType"], "tombstone");
        assert!(parsed.get("text").is_none());
        assert_matches_vendored_schema(&parsed["tombstone"], "tombstoneFrameBody");
        assert_eq!(
            parsed["tombstone"]["target"]["targetMessageId"],
            json!({ "$bytes": expected_b64 })
        );
        assert_eq!(parsed["tombstone"]["target"]["targetSeq"], 7);
        assert!(parsed["tombstone"].get("messageId").is_none());

        // Round-trip through parse_mutation_row.
        let row = parse_mutation_row("tomb-1", 8, "did:plc:alice#dev1", &encoded)
            .expect("parse_mutation_row should decode canonical tombstone");
        assert_eq!(
            row.kind,
            MutationRowKind::Tombstone {
                target_message_id: target_id.to_string(),
                target_seq: Some(7),
            }
        );

        // Boundary targetSeq values (1 and MAX_SAFE_TARGET_SEQ = 9007199254740991).
        for boundary_seq in [1u64, MAX_SAFE_TARGET_SEQ] {
            let ok = canonical_tombstone_frame_json(target_id, Some(boundary_seq)).unwrap();
            let v: Value = serde_json::from_str(&ok).unwrap();
            assert_matches_vendored_schema(&v["tombstone"], "tombstoneFrameBody");
            assert_eq!(v["tombstone"]["target"]["targetSeq"], boundary_seq);
        }

        // Absent, zero, and oversized sequences must fail with typed errors.
        assert_eq!(
            canonical_tombstone_frame_json(target_id, None),
            Err(InteractionFrameError::MissingTargetSeq)
        );
        assert_eq!(
            canonical_tombstone_frame_json(target_id, Some(0)),
            Err(InteractionFrameError::TargetSeqOutOfRange(0))
        );
        assert_eq!(
            canonical_tombstone_frame_json(target_id, Some(MAX_SAFE_TARGET_SEQ + 1)),
            Err(InteractionFrameError::TargetSeqOutOfRange(
                MAX_SAFE_TARGET_SEQ + 1
            ))
        );
        assert_eq!(
            canonical_tombstone_frame_json("", Some(1)),
            Err(InteractionFrameError::EmptyTargetMessageId)
        );
        assert!(matches!(
            canonical_tombstone_frame_json("not-a-uuid", Some(1)),
            Err(InteractionFrameError::InvalidTargetMessageId(_))
        ));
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
    fn resolve_mutations_rejects_missing_zero_unsafe_mismatched_and_non_earlier_target_seq() {
        let target_id = "032abf74-1111-4222-8333-444455556666";
        let original = MutationRow {
            id: target_id.to_string(),
            seq: 42,
            sender_did: "did:plc:alice#dev1".to_string(),
            kind: MutationRowKind::Message {
                text: "original at 42".to_string(),
            },
        };

        let invalid_cases: Vec<MutationRow> = vec![
            // Tombstones: missing, zero, unsafe/oversized, mismatched, preceding (seq 41), same-seq (seq 42).
            MutationRow {
                id: "t-missing".to_string(),
                seq: 43,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Tombstone {
                    target_message_id: target_id.to_string(),
                    target_seq: None,
                },
            },
            MutationRow {
                id: "t-zero".to_string(),
                seq: 43,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Tombstone {
                    target_message_id: target_id.to_string(),
                    target_seq: Some(0),
                },
            },
            MutationRow {
                id: "t-unsafe".to_string(),
                seq: 43,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Tombstone {
                    target_message_id: target_id.to_string(),
                    target_seq: Some(MAX_SAFE_TARGET_SEQ + 1),
                },
            },
            MutationRow {
                id: "t-mismatch".to_string(),
                seq: 43,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Tombstone {
                    target_message_id: target_id.to_string(),
                    target_seq: Some(41),
                },
            },
            MutationRow {
                id: "t-precedes".to_string(),
                seq: 41,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Tombstone {
                    target_message_id: target_id.to_string(),
                    target_seq: Some(42),
                },
            },
            MutationRow {
                id: "t-same-seq".to_string(),
                seq: 42,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Tombstone {
                    target_message_id: target_id.to_string(),
                    target_seq: Some(42),
                },
            },
            // Edits: missing, zero, unsafe/oversized, mismatched, preceding (seq 41), same-seq (seq 42).
            MutationRow {
                id: "e-missing".to_string(),
                seq: 43,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Edit {
                    target_message_id: target_id.to_string(),
                    target_seq: None,
                    replacement_text: "bad edit".to_string(),
                },
            },
            MutationRow {
                id: "e-zero".to_string(),
                seq: 43,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Edit {
                    target_message_id: target_id.to_string(),
                    target_seq: Some(0),
                    replacement_text: "bad edit".to_string(),
                },
            },
            MutationRow {
                id: "e-unsafe".to_string(),
                seq: 43,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Edit {
                    target_message_id: target_id.to_string(),
                    target_seq: Some(MAX_SAFE_TARGET_SEQ + 1),
                    replacement_text: "bad edit".to_string(),
                },
            },
            MutationRow {
                id: "e-mismatch".to_string(),
                seq: 43,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Edit {
                    target_message_id: target_id.to_string(),
                    target_seq: Some(41),
                    replacement_text: "bad edit".to_string(),
                },
            },
            MutationRow {
                id: "e-precedes".to_string(),
                seq: 41,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Edit {
                    target_message_id: target_id.to_string(),
                    target_seq: Some(42),
                    replacement_text: "bad edit".to_string(),
                },
            },
            MutationRow {
                id: "e-same-seq".to_string(),
                seq: 42,
                sender_did: "did:plc:alice#dev1".to_string(),
                kind: MutationRowKind::Edit {
                    target_message_id: target_id.to_string(),
                    target_seq: Some(42),
                    replacement_text: "bad edit".to_string(),
                },
            },
        ];

        for invalid in &invalid_cases {
            // Check both arrival orders: original first, then mutation first.
            for rows in [
                vec![original.clone(), invalid.clone()],
                vec![invalid.clone(), original.clone()],
            ] {
                let resolved = resolve_message_mutations(&rows);
                assert_eq!(resolved.len(), 1, "case {}", invalid.id);
                assert!(!resolved[0].deleted, "case {} must not delete", invalid.id);
                assert!(!resolved[0].edited, "case {} must not edit", invalid.id);
                assert_eq!(
                    resolved[0].text, "original at 42",
                    "case {} must preserve original text",
                    invalid.id
                );
            }
        }

        // Valid edit and tombstone arriving before the original still resolve independently of arrival order.
        let valid_edit = MutationRow {
            id: "e-valid".to_string(),
            seq: 45,
            sender_did: "did:plc:alice#dev2".to_string(),
            kind: MutationRowKind::Edit {
                target_message_id: target_id.to_string(),
                target_seq: Some(42),
                replacement_text: "valid edit".to_string(),
            },
        };
        let valid_tombstone = MutationRow {
            id: "t-valid".to_string(),
            seq: 44,
            sender_did: "did:plc:alice#dev2".to_string(),
            kind: MutationRowKind::Tombstone {
                target_message_id: target_id.to_string(),
                target_seq: Some(42),
            },
        };
        let edit_before_original =
            resolve_message_mutations(&[valid_edit.clone(), original.clone()]);
        assert_eq!(edit_before_original[0].text, "valid edit");
        assert!(edit_before_original[0].edited);
        assert!(!edit_before_original[0].deleted);

        let tombstone_before_original =
            resolve_message_mutations(&[valid_tombstone, valid_edit, original]);
        assert!(tombstone_before_original[0].deleted);
        assert!(!tombstone_before_original[0].edited);
        assert!(tombstone_before_original[0].text.is_empty());
    }

    #[test]
    fn parse_mutation_row_rejects_malformed_inbound_edits_and_deletes() {
        let target_id = "032abf74-1111-4222-8333-444455556666";
        let valid_bytes = json!({ "$bytes": "Ayq/dBERQiKDM0REVVVmZg==" });

        let malformed_payloads: Vec<(&str, Value)> = vec![
            // Missing targetSeq
            (
                "tombstone missing targetSeq",
                json!({
                    "version": 1,
                    "messageType": "tombstone",
                    "tombstone": {
                        "$type": "blue.catbird.chat.defs#tombstoneFrameBody",
                        "target": { "targetMessageId": valid_bytes }
                    }
                }),
            ),
            (
                "edit missing targetSeq",
                json!({
                    "version": 1,
                    "messageType": "edit",
                    "edit": {
                        "$type": "blue.catbird.chat.defs#editFrameBody",
                        "target": { "targetMessageId": valid_bytes },
                        "replacementText": "updated"
                    }
                }),
            ),
            // Zero targetSeq
            (
                "tombstone zero targetSeq",
                json!({
                    "version": 1,
                    "messageType": "tombstone",
                    "tombstone": {
                        "$type": "blue.catbird.chat.defs#tombstoneFrameBody",
                        "target": { "targetMessageId": valid_bytes, "targetSeq": 0 }
                    }
                }),
            ),
            (
                "edit zero targetSeq",
                json!({
                    "version": 1,
                    "messageType": "edit",
                    "edit": {
                        "$type": "blue.catbird.chat.defs#editFrameBody",
                        "target": { "targetMessageId": valid_bytes, "targetSeq": 0 },
                        "replacementText": "updated"
                    }
                }),
            ),
            // Oversized / unsafe targetSeq
            (
                "tombstone unsafe targetSeq",
                json!({
                    "version": 1,
                    "messageType": "tombstone",
                    "tombstone": {
                        "$type": "blue.catbird.chat.defs#tombstoneFrameBody",
                        "target": { "targetMessageId": valid_bytes, "targetSeq": MAX_SAFE_TARGET_SEQ + 1 }
                    }
                }),
            ),
            (
                "edit string targetSeq",
                json!({
                    "version": 1,
                    "messageType": "edit",
                    "edit": {
                        "$type": "blue.catbird.chat.defs#editFrameBody",
                        "target": { "targetMessageId": valid_bytes, "targetSeq": "42" },
                        "replacementText": "updated"
                    }
                }),
            ),
            // Malformed typed identifiers: plain UUID string, wrong byte length, invalid base64, extra keys, wrong $type, fallback bypass.
            (
                "typed edit plain string targetMessageId",
                json!({
                    "version": 1,
                    "messageType": "edit",
                    "edit": {
                        "$type": "blue.catbird.chat.defs#editFrameBody",
                        "target": { "targetMessageId": target_id, "targetSeq": 42 },
                        "replacementText": "updated"
                    }
                }),
            ),
            (
                "typed tombstone plain string targetMessageId",
                json!({
                    "version": 1,
                    "messageType": "tombstone",
                    "tombstone": {
                        "$type": "blue.catbird.chat.defs#tombstoneFrameBody",
                        "target": { "targetMessageId": target_id, "targetSeq": 42 }
                    }
                }),
            ),
            (
                "typed tombstone short $bytes",
                json!({
                    "version": 1,
                    "messageType": "tombstone",
                    "tombstone": {
                        "$type": "blue.catbird.chat.defs#tombstoneFrameBody",
                        "target": { "targetMessageId": { "$bytes": "AQID" }, "targetSeq": 42 }
                    }
                }),
            ),
            (
                "typed edit invalid base64 $bytes",
                json!({
                    "version": 1,
                    "messageType": "edit",
                    "edit": {
                        "$type": "blue.catbird.chat.defs#editFrameBody",
                        "target": { "targetMessageId": { "$bytes": "!!!bad!!!" }, "targetSeq": 42 },
                        "replacementText": "updated"
                    }
                }),
            ),
            (
                "typed tombstone extra key in $bytes",
                json!({
                    "version": 1,
                    "messageType": "tombstone",
                    "tombstone": {
                        "$type": "blue.catbird.chat.defs#tombstoneFrameBody",
                        "target": {
                            "targetMessageId": { "$bytes": "Ayq/dBERQiKDM0REVVVmZg==", "extra": 1 },
                            "targetSeq": 42
                        }
                    }
                }),
            ),
            (
                "typed edit mismatched $type",
                json!({
                    "version": 1,
                    "messageType": "edit",
                    "edit": {
                        "$type": "blue.catbird.chat.defs#tombstoneFrameBody",
                        "target": { "targetMessageId": valid_bytes, "targetSeq": 42 },
                        "replacementText": "updated"
                    }
                }),
            ),
            (
                "untyped tombstone malformed target must not fall back to top-level messageId",
                json!({
                    "version": 1,
                    "messageType": "tombstone",
                    "tombstone": {
                        "target": { "targetMessageId": { "$bytes": "AQID" }, "targetSeq": 42 },
                        "messageId": target_id,
                        "targetSeq": 42
                    }
                }),
            ),
        ];

        let original_row = parse_mutation_row(
            target_id,
            42,
            "did:plc:alice#dev1",
            r#"{"version":1,"text":"hello 42"}"#,
        )
        .expect("parse original");

        for (label, payload) in malformed_payloads {
            let raw = serde_json::to_string(&payload).unwrap();
            assert!(
                parse_mutation_row("mut-bad", 43, "did:plc:alice#dev1", &raw).is_none(),
                "{label} must be rejected by parse_mutation_row"
            );
        }

        // Canonical inbound tombstone and edit at seq 41 targeting seq 42 parse structurally
        // but must be rejected by resolve_message_mutations because targetSeq is not strictly earlier.
        let canonical_edit = canonical_edit_frame_json(target_id, Some(42), "too early").unwrap();
        let canonical_tomb = canonical_tombstone_frame_json(target_id, Some(42)).unwrap();
        let early_edit = parse_mutation_row("e-41", 41, "did:plc:alice#dev1", &canonical_edit)
            .expect("structurally valid edit");
        let early_tomb = parse_mutation_row("t-41", 41, "did:plc:alice#dev1", &canonical_tomb)
            .expect("structurally valid tombstone");
        let resolved_early =
            resolve_message_mutations(&[early_tomb, early_edit, original_row.clone()]);
        assert_eq!(resolved_early.len(), 1);
        assert!(!resolved_early[0].deleted);
        assert!(!resolved_early[0].edited);
        assert_eq!(resolved_early[0].text, "hello 42");

        // Canonical inbound edit at seq 43 and tombstone at seq 44 targeting seq 42 succeed
        // regardless of arrival order.
        let valid_edit = parse_mutation_row("e-43", 43, "did:plc:alice#dev2", &canonical_edit)
            .expect("valid edit");
        let valid_tomb = parse_mutation_row("t-44", 44, "did:plc:alice#dev2", &canonical_tomb)
            .expect("valid tombstone");
        let edited = resolve_message_mutations(&[valid_edit.clone(), original_row.clone()]);
        assert_eq!(edited[0].text, "too early");
        assert!(edited[0].edited);
        assert!(!edited[0].deleted);

        let deleted = resolve_message_mutations(&[valid_tomb, valid_edit, original_row]);
        assert!(deleted[0].deleted);
        assert!(!deleted[0].edited);
        assert!(deleted[0].text.is_empty());

        // Receive-path structured frame detector accepts canonical edit/tombstone frames
        // and rejects wrapped JSON-looking text or malformed typed identifiers.
        assert!(is_structured_mutation_frame(&canonical_edit));
        assert!(is_structured_mutation_frame(&canonical_tomb));
        let wrapped_text = json!({ "text": canonical_edit }).to_string();
        assert!(!is_structured_mutation_frame(&wrapped_text));
        let bad_id_frame = json!({
            "version": 1,
            "messageType": "tombstone",
            "tombstone": {
                "$type": "blue.catbird.chat.defs#tombstoneFrameBody",
                "target": { "targetMessageId": target_id, "targetSeq": 42 }
            }
        })
        .to_string();
        assert!(!is_structured_mutation_frame(&bad_id_frame));
    }

    #[test]
    fn local_deleted_message_key_normalizes_ids() {
        assert_eq!(
            local_deleted_message_key("  ABC-123  ", "  DEF-456 "),
            "local_deleted_message:abc-123:def-456"
        );
    }

    #[test]
    fn is_original_message_body_rejects_mutations_and_unavailable_target_formats() {
        let target_id = "032abf74-1111-4222-8333-444455556666";
        assert!(is_original_message_body(r#"{"version":1,"text":"hello"}"#));
        assert!(is_original_message_body(
            r#"{"version":1,"messageType":"image","embed":{}}"#
        ));
        assert!(!is_original_message_body("   "));
        let edit_json = canonical_edit_frame_json(target_id, Some(1), "fixed").unwrap();
        let tomb_json = canonical_tombstone_frame_json(target_id, Some(1)).unwrap();
        assert!(!is_original_message_body(&edit_json));
        assert!(!is_original_message_body(&tomb_json));
        assert!(!is_original_message_body(
            r#"{"version":1,"messageType":"reaction","reaction":{}}"#
        ));
        let err = InteractionFrameError::UnavailableTarget("missing row".to_string());
        assert_eq!(err.to_string(), "unavailable target: missing row");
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

//! Shared `I13` sequencer receipt signing and sequencer DID document helpers.
#![allow(dead_code)]

use std::ops::RangeInclusive;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use catbird_mls::chat_v2::transcript::{
    decode_strict_json, project_signed_body, SignedMutationKind, SigningTranscript,
};
use catbird_mls::client::chat_wire;
use labyrinth_protocol::receipt::{sign_sequencer_receipt, SequencerReceiptPayload};
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use wasm_bindgen::closure::Closure;

use super::DEFAULT_SEQUENCER;

/// The sequencer's ES256 key for its receipt method `#mls-receipt-<generation>`.
/// Generation 1 uses `[19; 32]`.
pub fn sequencer_key(generation: u64) -> SigningKey {
    SigningKey::from_slice(&[18 + generation as u8; 32]).unwrap()
}

pub fn receipt_kid_for(sequencer_did: &str, generation: u64) -> String {
    format!("{sequencer_did}#mls-receipt-{generation}")
}

/// Build a `JsonWebKey2020` DID document publishing `#mls-receipt-<g>` for every generation in `generations`.
pub fn jwk_did_doc_for(sequencer_did: &str, generations: RangeInclusive<u64>) -> Value {
    let methods: Vec<Value> = generations
        .map(|generation| {
            let point = sequencer_key(generation)
                .verifying_key()
                .to_encoded_point(false);
            json!({
                "id": receipt_kid_for(sequencer_did, generation),
                "type": "JsonWebKey2020",
                "controller": sequencer_did,
                "publicKeyJwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                    "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
                },
            })
        })
        .collect();
    json!({"id": sequencer_did, "verificationMethod": methods})
}

pub fn control_mutation_digest_opt(body: &Value) -> Option<[u8; 32]> {
    let kind = body["$type"]
        .as_str()
        .and_then(SignedMutationKind::from_type_id)?;
    let strict = decode_strict_json(&serde_json::to_vec(body).unwrap()).unwrap();
    let projected = project_signed_body(kind, &strict).unwrap();
    let transcript = SigningTranscript::build_for(kind, &projected).unwrap();
    Some(*transcript.request_digest())
}

pub fn control_mutation_digest(body: &Value) -> [u8; 32] {
    control_mutation_digest_opt(body).expect("SignedMutationKind")
}

#[allow(clippy::too_many_arguments)]
pub fn sign_i13_receipt_json(
    body: &Value,
    coordinate: &Value,
    sequencer_did: &str,
    seq: u64,
    entry_id: String,
    archive_commitment: [u8; 32],
    signer: &SigningKey,
    kid: &str,
) -> Value {
    let payload = SequencerReceiptPayload {
        sequencer_did: sequencer_did.into(),
        conversation_id: coordinate["conversationId"].as_str().unwrap().into(),
        group_id: chat_wire::json_bytes(&coordinate["groupId"]).unwrap(),
        epoch: coordinate["epoch"].as_u64().unwrap(),
        sender_device_did_url: format!(
            "{}#{}",
            body["actorDid"].as_str().unwrap(),
            body["actorDeviceId"].as_str().unwrap()
        ),
        entry_id,
        archive_commitment,
        seq,
        issued_at_ms: js_sys::Date::now() as i64,
    };
    let signed = sign_sequencer_receipt(signer, kid, &payload).unwrap();
    json!({
        "sequencerDid": payload.sequencer_did,
        "conversationId": payload.conversation_id,
        "generation": coordinate["generation"],
        "groupId": STANDARD.encode(&payload.group_id),
        "epoch": payload.epoch,
        "senderDid": body["actorDid"],
        "senderDeviceId": body["actorDeviceId"],
        "entryId": payload.entry_id,
        "archiveCommitment": STANDARD.encode(payload.archive_commitment),
        "seq": payload.seq,
        "issuedAtMs": payload.issued_at_ms,
        "kid": signed.key_id,
        "signature": STANDARD.encode(signed.signature),
    })
}

pub fn receipt_for_with_key(
    body: &Value,
    sequencer_did: &str,
    seq: u64,
    entry_id_override: Option<&str>,
    control: bool,
    signer: &SigningKey,
    kid: &str,
) -> Value {
    let coordinate = if control {
        body.get("next")
            .or_else(|| body.get("successor"))
            .or_else(|| body.get("retired"))
            .or_else(|| body.get("prior"))
            .expect("control coordinate")
    } else {
        &body["prior"]
    };
    let (entry_id, archive_commitment) = if control {
        let eid = entry_id_override
            .or_else(|| body["transitionId"].as_str())
            .or_else(|| body["leaveRequestId"].as_str())
            .unwrap()
            .to_owned();
        (eid, control_mutation_digest(body))
    } else {
        (
            body["messageId"].as_str().unwrap().to_owned(),
            chat_wire::json_bytes(&body["aad"]["archiveCommitment"])
                .unwrap()
                .try_into()
                .unwrap(),
        )
    };
    sign_i13_receipt_json(
        body,
        coordinate,
        sequencer_did,
        seq,
        entry_id,
        archive_commitment,
        signer,
        kid,
    )
}

/// `I13` receipt callback for JS mock fixtures.
/// Expects JSON `{ body, seq, sequencerDid?, keyGeneration?, control?, entryId? }`.
pub fn receipt_for(request: String) -> String {
    let request: Value = serde_json::from_str(&request).unwrap();
    let sequencer_did = request["sequencerDid"]
        .as_str()
        .unwrap_or(DEFAULT_SEQUENCER);
    let body = &request["body"];
    let generation = request["keyGeneration"].as_u64().unwrap_or(1);
    let control = request["control"].as_bool().unwrap_or(false);
    let seq = request["seq"].as_u64().unwrap();
    let entry_id_override = request["entryId"].as_str();
    let key = sequencer_key(generation);
    let kid = receipt_kid_for(sequencer_did, generation);
    receipt_for_with_key(
        body,
        sequencer_did,
        seq,
        entry_id_override,
        control,
        &key,
        &kid,
    )
    .to_string()
}

pub fn receipt_for_closure() -> Closure<dyn Fn(String) -> String> {
    Closure::new(receipt_for)
}

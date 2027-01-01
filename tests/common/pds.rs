//! Shared PDS repository key, TID, CARv1 repo proof, and DID document helpers.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};

use atproto_spaces::kem::{encode_p256_did_key, P256SecretKey};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use catbird_mls::labyrinth::repo_proof::{
    build_repo_proof_car_v1, encode_atproto_json_record_dagcbor,
};
use labyrinth::store::space::petrel_spaces::SigningKeyPair;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasm_bindgen::closure::Closure;

pub fn pds_repo_key(did: &str) -> P256SecretKey {
    let mut h = Sha256::new();
    h.update(b"test-pds-repo-key:");
    h.update(did.as_bytes());
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&h.finalize());
    seed[0] = (seed[0] & 0x7f) | 1;
    P256SecretKey::from_slice(&seed).unwrap()
}

/// `secret` in the form repository proofs are signed with.
pub fn repo_proof_key(secret: &P256SecretKey) -> SigningKeyPair {
    SigningKeyPair::from_p256_bytes(&secret.to_bytes()).unwrap()
}

pub fn derived_p256_key(domain: &[u8], did: &str, purpose: &[u8]) -> P256SecretKey {
    for attempt in 0u32..128 {
        let mut h = Sha256::new();
        h.update(domain);
        h.update(purpose);
        h.update(did.as_bytes());
        h.update(attempt.to_be_bytes());
        if let Ok(secret) = P256SecretKey::from_slice(&h.finalize()) {
            return secret;
        }
    }
    panic!("fixture P-256 key derivation exhausted");
}

pub fn pds_tid(seq: u64) -> String {
    const ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
    let v = (1u64 << 62) | seq;
    (0..13)
        .rev()
        .map(|i| ALPHABET[((v >> (5 * i)) & 31) as usize] as char)
        .collect()
}

pub fn pds_repo_op(op: String, a: String, b: String, c: String, d: String) -> String {
    static REV_SEQ: AtomicU64 = AtomicU64::new(1);
    match op.as_str() {
        "doc" => {
            let sign_mb = encode_p256_did_key(&pds_repo_key(&a).public_key());
            json!({
                "id": a,
                "verificationMethod": [{
                    "id": format!("{a}#atproto"),
                    "controller": a,
                    "type": "Multikey",
                    "publicKeyMultibase": sign_mb.strip_prefix("did:key:").unwrap(),
                }],
                "service": [{
                    "id": format!("{a}#atproto_pds"),
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": b,
                }],
            })
            .to_string()
        }
        "cid" => {
            let v: Value = serde_json::from_str(&a).unwrap();
            let (cid, _) = encode_atproto_json_record_dagcbor(&v).unwrap();
            cid.to_string()
        }
        "car" => {
            let v: Value = serde_json::from_str(&d).unwrap();
            let (_, dagcbor) = encode_atproto_json_record_dagcbor(&v).unwrap();
            let sk = repo_proof_key(&pds_repo_key(&a));
            let rev = pds_tid(REV_SEQ.fetch_add(1, Ordering::Relaxed));
            let (_, car) =
                build_repo_proof_car_v1(&a, &rev, &[(format!("{b}/{c}"), dagcbor)], &sk).unwrap();
            STANDARD.encode(car)
        }
        other => panic!("unknown pds_repo_op: {other}"),
    }
}

pub fn pds_repo_op_closure() -> Closure<dyn Fn(String, String, String, String, String) -> String> {
    Closure::new(pds_repo_op)
}

pub fn multikey_did_doc(
    did: &str,
    service_endpoint: &str,
    sign_key: &P256SecretKey,
    kem_key: Option<&P256SecretKey>,
    extra_methods: Vec<Value>,
) -> Value {
    let sign_mb = encode_p256_did_key(&sign_key.public_key());
    let mut methods = vec![json!({
        "id": format!("{did}#atproto"),
        "controller": did,
        "type": "Multikey",
        "publicKeyMultibase": sign_mb.strip_prefix("did:key:").unwrap(),
    })];
    if let Some(kem) = kem_key {
        let kem_mb = encode_p256_did_key(&kem.public_key());
        methods.push(json!({
            "id": format!("{did}#atproto_kem"),
            "controller": did,
            "type": "Multikey",
            "publicKeyMultibase": kem_mb.strip_prefix("did:key:").unwrap(),
        }));
    }
    methods.extend(extra_methods);
    json!({
        "id": did,
        "verificationMethod": methods,
        "service": [{
            "id": format!("{did}#atproto_pds"),
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": service_endpoint,
        }],
    })
}

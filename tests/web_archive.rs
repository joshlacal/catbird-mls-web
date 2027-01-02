//! Browser Labyrinth archive as a transport sender (SPEC p.40-41) over real encrypted OPFS.
//! Alice's web device is enrolled for chat, not for Labyrinth. Alice and Bob each hold a
//! Labyrinth epoch generated here and attested by their account's enrolled MLS device key. A
//! stateful fetch fixture serves the PDS device records, Alice's `mailboxKeys/self` from her own
//! PDS, Bob's only through the home DS relay, `mls-ds` `getEpochHead`, and captures Space
//! `applyWrites`. The queued row is Alice's own send with a real frame nonce, `I13` receipt and
//! original sender attestation, stored as `finish_application_send` stores it.
#![cfg(target_arch = "wasm32")]
mod common;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::task::{Context, Poll, Waker};

use atproto_spaces::{
    http_signature::verify_credential_request,
    kem::{decapsulate_p256, decode_p256_did_key, encode_p256_did_key, P256SecretKey},
    lthash::compute_dagcbor_cid,
    mac::{
        parse_accept_signature, sign_record_mac, MacProfile, ACCEPT_SIGNATURE_HEADER,
        SIGNATURE_HEADER, SIGNATURE_INPUT_HEADER,
    },
    tokens::{
        mint_space_token, verify_space_token, SpaceKeyResolver, SpaceSigningKey, SpaceTokenClaims,
        SpaceTokenKind, SpaceVerifyingKey,
    },
    SpaceUri,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use catbird_mls::client::{chat_wire, QueuedLabyrinthArchivePayload};
use catbird_mls::labyrinth::repo_proof::build_repo_proof_car_v1;
use catbird_mls::messaging::receive::{
    OriginalSenderArchiveAttestationEnvelope, PrivateMessageAadEnvelope,
};
use catbird_mls::storage::driver_wasm::{WasmAccountDb, WasmSqlBackend as _};
use catbird_mls::storage::{GroupMetadataRow, LabyrinthQueueRow};
use common::client::{account_db, device_signer, did, enroll_client, open_client as open};
use common::fetch::RestoreFetch;
use common::pds::{derived_p256_key, multikey_did_doc};
use common::receipt::sequencer_key as common_sequencer_key;
use labyrinth::mailbox::{EpochPublic, MailboxKeys};
use labyrinth::records::{Batch, EpochPublicDef, MailboxKeysRecord, MekDistribution};
use labyrinth_protocol::receipt::{
    expected_receipt_key_id, sign_sequencer_receipt, SequencerReceiptPayload,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer as _;
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;
wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[wasm_bindgen(inline_js = r#"
let fx;
export function installArchiveFixture(spaceHandler) {
  fx = {records: {}, cids: {}, docs: {}, proofs: {}, ownPds: {}, relay: {}, heads: {}, writes: [], calls: {}, failHead: false, alreadyExistsOnBatch: false, alreadyExistsOnSingleIndex: -1, singleBatchAttempt: 0};
  const { jsonReply, carReply } = globalThis.__catbirdTestFetch;
  globalThis.fetch = async (request) => {
    const reply = (body, status = 200) => jsonReply(request.url, body, status);
    const replyBytes = (base64, status = 200) => carReply(request.url, base64, status);
    const url = new URL(request.url);
    if (url.hostname === 'plc.directory') {
      const did = decodeURIComponent(url.pathname.slice(1));
      return did in fx.docs ? reply(fx.docs[did]) : reply({error: 'NotFound'}, 404);
    }
    if (url.pathname === '/.well-known/did.json') {
      const did = `did:web:${url.hostname}`;
      return did in fx.docs ? reply(fx.docs[did]) : reply({error: 'NotFound'}, 404);
    }
    const q = (name) => url.searchParams.get(name);
    const nsid = url.pathname.replace('/xrpc/', '');
    fx.calls[nsid] = (fx.calls[nsid] || 0) + 1;
    const text = request.method === 'POST' ? await request.clone().text() : '';
    const b = text ? JSON.parse(text).signedRequest?.body : undefined;
    const auth = request.headers.get('authorization');
    const denied = () => reply({error: 'AuthRequired', message: nsid}, 401);
    const ownPds = auth === 'Bearer session';
    const ds = auth === 'Bearer service-auth' && request.headers.has('catbird-partridge-read');
    const mailboxKeys = (store, did, rkey) => {
      const stored = rkey === 'self' ? store[did] : undefined;
      return stored
        ? reply({uri: `at://${did}/blue.catbird.partridge.mailboxKeys/self`, cid: stored.cid, value: stored.value})
        : reply({error: 'RecordNotFound', message: `${did} ${rkey}`}, 400);
    };
    switch (nsid) {
      case 'com.atproto.server.getServiceAuth': return reply({token: 'service-auth'});
      case 'com.atproto.repo.createRecord':
      case 'com.atproto.repo.putRecord': {
        const r = JSON.parse(text);
        const uri = `at://${r.repo}/${r.collection}/${r.rkey}`;
        fx.records[uri] = r.record;
        return reply({uri, cid: fx.cids[uri] || 'bafyfixture'});
      }
      case 'com.atproto.repo.listRecords': {
        const prefix = `at://${q('repo')}/${q('collection')}/`;
        return reply({records: Object.entries(fx.records).filter(([uri]) => uri.startsWith(prefix))
          .map(([uri, value]) => ({uri, cid: fx.cids[uri] || 'bafyfixture', value}))});
      }
      case 'com.atproto.sync.getRecord': {
        const uri = `at://${q('did')}/${q('collection')}/${q('rkey')}`;
        return uri in fx.proofs ? replyBytes(fx.proofs[uri]) : reply({error: 'RecordNotFound'}, 404);
      }
      case 'blue.catbird.chat.enrollDevice':
        return reply({device: {deviceId: b.deviceId, keyId: b.keyId, signaturePublicKey: b.signaturePublicKey,
          authGeneration: 1, status: 'active', availablePackageCount: 2, reservedPackageCount: 0,
          createdAt: '2026-11-07T00:00:00.000Z', updatedAt: '2026-11-07T00:00:00.000Z'}});
      case 'blue.catbird.chat.publishDirectRequestKeys': return reply({revision: b.revision, enabled: true});
      case 'blue.catbird.chat.replenishKeyPackages':
        fx.lastKey = b.keyPackages[0].bytes.$bytes || b.keyPackages[0].bytes;
        return reply({acceptedCount: b.keyPackages.length});
      case 'com.atproto.repo.getRecord':
        if (q('collection') === 'org.atgrp.declaration') return reply({error: 'RecordNotFound'}, 400);
        return ownPds ? mailboxKeys(fx.ownPds, q('repo'), q('rkey')) : denied();
      case 'blue.catbird.partridge.getMailboxKeysRecord':
        return ds ? mailboxKeys(fx.relay, q('did'), q('rkey')) : denied();
      case 'blue.catbird.partridge.getEpochHead': {
        if (!ds) return denied();
        if (fx.failHead) return reply({error: 'InternalServerError', message: 'transient outage'}, 503);
        const epoch = fx.heads[q('did')];
        return epoch ? reply({epoch}) : reply({error: 'EpochNotFound', message: q('did')}, 404);
      }
      case 'com.atproto.space.getDelegationToken':
      case 'com.atproto.space.authorizeSpaceSync':
      case 'com.atproto.space.listRecords':
      case 'com.atproto.space.getRecord': {
        const queryObj = Object.fromEntries(url.searchParams.entries());
        const headerObj = {};
        for (const [k, v] of request.headers.entries()) headerObj[k.toLowerCase()] = v;
        const res = JSON.parse(spaceHandler(nsid, JSON.stringify(queryObj), JSON.stringify(headerObj), text));
        const respHeaders = new Headers({ 'content-type': 'application/json' });
        for (const [k, v] of res.headers || []) respHeaders.append(k, v);
        const r = new Response(JSON.stringify(res.body), { status: res.status, headers: respHeaders });
        Object.defineProperty(r, 'url', { value: request.url });
        return r;
      }
      case 'com.atproto.space.applyWrites': {
        if (!ownPds) return denied();
        const input = JSON.parse(text);
        fx.writes.push(input);
        if (input.space === fx.unavailable) return reply({error: 'Unavailable'}, 503);
        const isBatchWrite = input.writes.every((w) => w.collection === 'blue.catbird.partridge.batch');
        if (isBatchWrite && input.writes.length > 1 && fx.alreadyExistsOnBatch) {
          fx.alreadyExistsOnBatch = false;
          return reply({error: 'RecordAlreadyExists', message: 'batch conflict'}, 409);
        }
        if (isBatchWrite && input.writes.length === 1 && fx.alreadyExistsOnSingleIndex >= 0) {
          const idx = fx.singleBatchAttempt++;
          if (idx === fx.alreadyExistsOnSingleIndex) {
            return reply({error: 'RecordAlreadyExists', message: 'record already exists'}, 409);
          }
        }
        return reply({results: input.writes.map((w) => ({$type: 'com.atproto.space.applyWrites#createResult',
          uri: `${input.space}/${input.repo}/${w.collection}/${w.rkey}`, cid: 'bafywrite'}))});
      }
      case 'blue.catbird.chat.acknowledgeEntries': {
        const a = JSON.parse(text);
        const upTo = Number(a?.upToSeq ?? 0);
        const cid = a?.conversationId;
        if (cid && upTo > 0) {
          fx.acked = fx.acked || {};
          fx.acked[cid] = Math.max(fx.acked[cid] || 0, upTo);
        }
        return reply({acknowledgedSeq: upTo, prunedCount: 0});
      }
      default: return reply({error: 'NotFound', message: nsid}, 404);
    }
  };
}
export function publishDidDoc(did, doc) { fx.docs[did] = JSON.parse(doc); }
export function faultDidDoc(did, fault) {
  const doc = fx.docs[did];
  if (fault === 'malformed') doc.id = `${did}-wrong`;
  if (fault === 'missing_atproto') {
    doc.verificationMethod = doc.verificationMethod.filter((method) => !method.id.endsWith('#atproto'));
  }
}
export function publishRepoProof(uri, cid, proof) { fx.cids[uri] = cid; fx.proofs[uri] = proof; }
export function deleteRecord(uri) { delete fx.records[uri]; delete fx.cids[uri]; delete fx.proofs[uri]; }
export function recordJson(uri) { return JSON.stringify(fx.records[uri]); }
export function publishMailboxKeys(did, record, cid, ownPds) {
  (ownPds ? fx.ownPds : fx.relay)[did] = {value: JSON.parse(record), cid};
}
export function publishEpochHead(did, epoch) { fx.heads[did] = JSON.parse(epoch); }
export function lastKey() { return fx.lastKey; }
export function spaceWrites() { return JSON.stringify(fx.writes); }
export function ackedSeq(cid) { return (fx.acked && fx.acked[cid]) || 0; }
export function failBatchApplyWritesAlreadyExists(singleIndex) {
  fx.alreadyExistsOnBatch = true;
  fx.alreadyExistsOnSingleIndex = singleIndex;
  fx.singleBatchAttempt = 0;
}
export function callCount(nsid) { return fx.calls[nsid] || 0; }
export function setUnavailableSpace(space) { fx.unavailable = space; }
export function setFailHead(fail) { fx.failHead = Boolean(fail); }
"#)]
extern "C" {
    fn installArchiveFixture(space_handler: &js_sys::Function);
    fn lastKey() -> String;
    fn publishDidDoc(did: &str, doc: &str);
    fn faultDidDoc(did: &str, fault: &str);
    fn publishRepoProof(uri: &str, cid: &str, proof: &str);
    fn deleteRecord(uri: &str);
    fn setUnavailableSpace(space: &str);
    fn setFailHead(fail: bool);
    fn recordJson(uri: &str) -> String;
    fn publishMailboxKeys(did: &str, record: &str, cid: &str, own_pds: bool);
    fn publishEpochHead(did: &str, epoch: &str);
    fn spaceWrites() -> String;
    fn ackedSeq(cid: &str) -> u32;
    fn failBatchApplyWritesAlreadyExists(single_index: i32);
    fn callCount(nsid: &str) -> u32;
}

const SEQUENCER: &str = common::DEFAULT_SEQUENCER;
const ALICE_DEVICE: &str = "00000000-0000-4000-8000-00000000a001";
const BOB_DEVICE: &str = "00000000-0000-4000-8000-00000000b001";
const TEXT: &str = r#"{"text":"archived from the web"}"#;

fn p256_key(did: &str, purpose: &[u8]) -> P256SecretKey {
    derived_p256_key(b"catbird-web-archive-fixture\0", did, purpose)
}

fn publish_did_document(did: &str) {
    let mut extra = Vec::new();
    if did == SEQUENCER {
        let receipt =
            encode_p256_did_key(&P256SecretKey::from_slice(&[19; 32]).unwrap().public_key());
        extra.push(json!({
            "id": format!("{did}#mls-receipt-1"),
            "controller": did,
            "type": "Multikey",
            "publicKeyMultibase": receipt.strip_prefix("did:key:").unwrap(),
        }));
    }
    let service_endpoint = if did == SEQUENCER {
        common::DEFAULT_DS_URL
    } else {
        common::DEFAULT_PDS_URL
    };
    let doc = multikey_did_doc(
        did,
        service_endpoint,
        &p256_key(did, b"sign"),
        Some(&p256_key(did, b"kem")),
        extra,
    );
    publishDidDoc(did, &serde_json::to_string(&doc).unwrap());
}

fn publish_record_proof(did: &str, collection: &str, rkey: &str, value: &Value) -> String {
    let typed: petrel_core::Value = serde_json::from_value(value.clone()).unwrap();
    let dagcbor = petrel_core::to_dag_cbor(&typed).unwrap();
    let cid = compute_dagcbor_cid(&dagcbor).to_string();
    let signing_key = common::pds::repo_proof_key(&p256_key(did, b"sign"));
    let (_, car) = build_repo_proof_car_v1(
        did,
        "3lb2zzzzzzzzz",
        &[(format!("{collection}/{rkey}"), dagcbor)],
        &signing_key,
    )
    .unwrap();
    let uri = format!("at://{did}/{collection}/{rkey}");
    publishRepoProof(&uri, &cid, &STANDARD.encode(car));
    cid
}

#[derive(Default)]
struct SpaceFixtureState {
    seq: u64,
    records: BTreeMap<(String, String, String, String), (String, Value)>,
    space_not_found_on: Option<String>,
}

type SpaceHandlerClosure = Closure<dyn FnMut(String, String, String, String) -> String>;

thread_local! {
    static SPACE_STATE: RefCell<SpaceFixtureState> = RefCell::new(SpaceFixtureState::default());
    static SPACE_HANDLER: RefCell<Option<SpaceHandlerClosure>> = const { RefCell::new(None) };
}

struct SpaceFixtureKeys;

#[async_trait::async_trait(?Send)]
impl SpaceKeyResolver for SpaceFixtureKeys {
    async fn resolve_atproto_key(
        &self,
        issuer: &str,
        _: bool,
    ) -> atproto_spaces::Result<SpaceVerifyingKey> {
        let did = issuer.split('#').next().unwrap_or(issuer);
        Ok(SpaceSigningKey::from_p256_secret(&p256_key(did, b"sign"), "#atproto").verifying_key())
    }
}

fn complete_sync<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = std::pin::pin!(future);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("sync fixture future unexpectedly yielded Pending"),
    }
}

fn set_space_not_found_on(nsid: Option<&str>) {
    SPACE_STATE.with(|s| {
        s.borrow_mut().space_not_found_on = nsid.map(str::to_owned);
    });
}

fn publish_space_record(space: &str, repo: &str, collection: &str, rkey: &str, value: Value) {
    let typed: petrel_core::Value = serde_json::from_value(value.clone()).unwrap();
    let dagcbor = petrel_core::to_dag_cbor(&typed).unwrap();
    let cid = compute_dagcbor_cid(&dagcbor).to_string();
    let space_raw = SpaceUri::parse_hedged(space).unwrap().raw;
    SPACE_STATE.with(|s| {
        s.borrow_mut().records.insert(
            (
                space_raw,
                repo.to_owned(),
                collection.to_owned(),
                rkey.to_owned(),
            ),
            (cid, value),
        );
    });
}

fn space_reply(status: u16, headers: Vec<(String, String)>, body: Value) -> String {
    serde_json::to_string(&json!({
        "status": status,
        "headers": headers,
        "body": body,
    }))
    .unwrap()
}

fn verify_space_read_headers(
    headers: &BTreeMap<String, String>,
    space: &SpaceUri,
    writer: &str,
    now_secs: u64,
) {
    let auth = headers
        .get("authorization")
        .expect("space read authorization header");
    let jwt = auth
        .strip_prefix("Atproto-Space-Credential ")
        .expect("Atproto-Space-Credential prefix");
    let claims = complete_sync(verify_space_token(
        SpaceTokenKind::Credential,
        jwt,
        &SpaceFixtureKeys,
        now_secs,
    ))
    .expect("verify Space credential");
    assert_eq!(claims.iss, space.authority);
    assert_eq!(SpaceUri::parse_hedged(&claims.sub).unwrap().raw, space.raw);
    let mut header_map = http::HeaderMap::new();
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            http::header::HeaderName::from_bytes(k.as_bytes()),
            http::header::HeaderValue::from_str(v),
        ) {
            header_map.insert(name, val);
        }
    }
    let proof =
        verify_credential_request(&header_map, claims.cnf_kid.as_deref().unwrap(), now_secs)
            .expect("verify Space RFC 9421 PoP");
    assert_eq!(proof.credential_jwt, jwt);
    assert_eq!(proof.audience_did, writer);
}

fn handle_space_request(
    nsid: &str,
    query_json: &str,
    headers_json: &str,
    body_text: &str,
) -> String {
    let not_found = SPACE_STATE.with(|s| s.borrow().space_not_found_on.as_deref() == Some(nsid));
    if not_found {
        return space_reply(
            404,
            vec![],
            json!({ "error": "SpaceNotFound", "message": "space does not exist" }),
        );
    }
    let query: BTreeMap<String, String> = serde_json::from_str(query_json).unwrap();
    let headers: BTreeMap<String, String> = serde_json::from_str(headers_json).unwrap();
    let now_secs = (js_sys::Date::now() / 1000.0) as u64;
    let next_seq = || {
        SPACE_STATE.with(|s| {
            let mut st = s.borrow_mut();
            st.seq += 1;
            st.seq
        })
    };

    match nsid {
        "com.atproto.space.getDelegationToken" => {
            if headers.get("authorization").map(String::as_str) != Some("Bearer session") {
                return space_reply(401, vec![], json!({ "error": "AuthRequired" }));
            }
            let space = SpaceUri::parse_hedged(query.get("space").unwrap()).unwrap();
            let seq = next_seq();
            let claims = SpaceTokenClaims {
                iss: space.authority.clone(),
                sub: space.raw,
                aud: Some(format!("{}#atproto_pds", space.authority)),
                iat: now_secs,
                exp: now_secs + 60,
                jti: format!("del-{seq}"),
                cnf_kid: None,
            };
            let token = mint_space_token(
                SpaceTokenKind::Delegation,
                &SpaceSigningKey::from_p256_secret(
                    &p256_key(&space.authority, b"sign"),
                    "#atproto",
                ),
                &claims,
            )
            .unwrap();
            space_reply(200, vec![], json!({ "token": token }))
        }
        "com.atproto.space.authorizeSpaceSync" => {
            if headers.get("authorization").map(String::as_str) != Some("Bearer session") {
                return space_reply(401, vec![], json!({ "error": "AuthRequired" }));
            }
            let body: Value = serde_json::from_str(body_text).unwrap();
            let space = SpaceUri::parse_hedged(body["space"].as_str().unwrap()).unwrap();
            let kid = body["credentialKey"].as_str().unwrap();
            decode_p256_did_key(kid).unwrap();
            let _ = complete_sync(verify_space_token(
                SpaceTokenKind::Delegation,
                body["delegationToken"].as_str().unwrap(),
                &SpaceFixtureKeys,
                now_secs,
            ))
            .unwrap();
            let seq = next_seq();
            let claims = SpaceTokenClaims {
                iss: space.authority.clone(),
                sub: space.raw,
                aud: None,
                iat: now_secs,
                exp: now_secs + 600,
                jti: format!("cred-{seq}"),
                cnf_kid: Some(kid.to_owned()),
            };
            let credential = mint_space_token(
                SpaceTokenKind::Credential,
                &SpaceSigningKey::from_p256_secret(
                    &p256_key(&space.authority, b"sign"),
                    "#atproto",
                ),
                &claims,
            )
            .unwrap();
            let expires = chrono::DateTime::from_timestamp(claims.exp as i64, 0)
                .unwrap()
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            space_reply(
                200,
                vec![],
                json!({ "credential": credential, "expiresAt": expires }),
            )
        }
        "com.atproto.space.listRecords" => {
            let space = SpaceUri::parse_hedged(query.get("space").unwrap()).unwrap();
            let repo = query.get("repo").unwrap();
            verify_space_read_headers(&headers, &space, repo, now_secs);
            let collection = query.get("collection");
            let exclude = query.get("excludeValues").map(String::as_str) == Some("true");
            let records: Vec<Value> = SPACE_STATE.with(|s| {
                s.borrow()
                    .records
                    .iter()
                    .filter(|((sp, rp, col, _), _)| {
                        sp == &space.raw && rp == repo && collection.is_none_or(|c| c == col)
                    })
                    .map(|((_, _, col, rkey), (cid, value))| {
                        let mut item = json!({
                            "collection": col,
                            "rkey": rkey,
                            "cid": cid,
                        });
                        if !exclude {
                            item["value"] = value.clone();
                        }
                        item
                    })
                    .collect()
            });
            space_reply(200, vec![], json!({ "records": records }))
        }
        "com.atproto.space.getRecord" => {
            let space = SpaceUri::parse_hedged(query.get("space").unwrap()).unwrap();
            let repo = query.get("repo").unwrap();
            let collection = query.get("collection").unwrap();
            let rkey = query.get("rkey").unwrap();
            verify_space_read_headers(&headers, &space, repo, now_secs);
            let record = SPACE_STATE.with(|s| {
                s.borrow()
                    .records
                    .get(&(
                        space.raw.clone(),
                        repo.clone(),
                        collection.clone(),
                        rkey.clone(),
                    ))
                    .cloned()
            });
            let Some((cid, value)) = record else {
                return space_reply(404, vec![], json!({ "error": "RecordNotFound" }));
            };
            let uri = space.record_uri(repo, collection, rkey).unwrap();
            let accept_sig = headers
                .get(&ACCEPT_SIGNATURE_HEADER.to_ascii_lowercase())
                .expect("Accept-Signature header");
            let (label, share) = parse_accept_signature(accept_sig, MacProfile::Record).unwrap();
            let secret = decapsulate_p256(&p256_key(repo, b"kem"), &share).unwrap();
            let (mac, _) = sign_record_mac(&secret, &share, &label, &uri, &cid).unwrap();
            let resp_headers = vec![
                (mac.covered_header_name.to_owned(), mac.covered_header),
                (SIGNATURE_INPUT_HEADER.to_owned(), mac.signature_input),
                (SIGNATURE_HEADER.to_owned(), mac.signature),
                ("vary".to_owned(), ACCEPT_SIGNATURE_HEADER.to_owned()),
            ];
            space_reply(
                200,
                resp_headers,
                json!({ "uri": uri, "cid": cid, "value": value }),
            )
        }
        _ => space_reply(404, vec![], json!({ "error": "NotFound", "message": nsid })),
    }
}

fn install() -> RestoreFetch {
    SPACE_STATE.with(|s| *s.borrow_mut() = SpaceFixtureState::default());
    let guard = RestoreFetch::capture_with_cleanup(|| {
        SPACE_HANDLER.with(|h| *h.borrow_mut() = None);
        SPACE_STATE.with(|s| *s.borrow_mut() = SpaceFixtureState::default());
    });
    let closure: SpaceHandlerClosure = Closure::wrap(Box::new(
        |nsid: String, query: String, headers: String, body: String| -> String {
            handle_space_request(&nsid, &query, &headers, &body)
        },
    )
        as Box<dyn FnMut(String, String, String, String) -> String>);
    let func = closure.as_ref().unchecked_ref::<js_sys::Function>().clone();
    SPACE_HANDLER.with(|h| *h.borrow_mut() = Some(closure));
    installArchiveFixture(&func);
    guard
}

/// Enroll both chat devices (their PDS device records land in the fixture) and return their
/// MLS signing keys.
async fn enroll(alice: &str, bob: &str) -> (SignatureKeyPair, SignatureKeyPair) {
    publish_did_document(SEQUENCER);
    for (did, device_id) in [(alice, ALICE_DEVICE), (bob, BOB_DEVICE)] {
        publish_did_document(did);
        let client = open(did, device_id).await;
        enroll_client(&client).await;
        for (collection, rkey) in [
            ("blue.catbird.chat.device", device_id),
            ("blue.catbird.chat.declaration", "self"),
        ] {
            let uri = format!("at://{did}/{collection}/{rkey}");
            let value: Value = serde_json::from_str(&recordJson(&uri)).unwrap();
            publish_record_proof(did, collection, rkey, &value);
        }
    }
    (
        device_signer(&account_db(alice)),
        device_signer(&account_db(bob)),
    )
}

/// The account's MLS device key as its Labyrinth transport key ([CB-3]).
struct Device<'a>(&'a SignatureKeyPair);
impl labyrinth::sign::TransportSigner for Device<'_> {
    fn transport_public_key(&self) -> [u8; 32] {
        self.0.public().try_into().unwrap()
    }
    fn sign_transport(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).unwrap().try_into().unwrap()
    }
}

/// Epoch `seq` of `did`, attested by its device, as `mailboxKeys/self` (on the own PDS or behind
/// the relay) and, with `ds_head`, as its `mls-ds` head.
fn publish_epoch_seq(
    did: &str,
    device: &SignatureKeyPair,
    seq: u64,
    previous: Option<([u8; 32], &MailboxKeys)>,
    seed: u8,
    own_pds: bool,
    ds_head: bool,
) -> (EpochPublic, MailboxKeys) {
    let keys = MailboxKeys::derive(&[seed; 32], seq);
    let prev_head = previous.map(|(head, _)| head);
    let prev_sig = previous.map(|(_, prev_keys)| &prev_keys.sig_secret);
    let epoch = EpochPublic::sign(
        did,
        seq,
        &keys,
        [seed; 32],
        prev_head,
        prev_sig,
        &Device(device),
    )
    .unwrap();
    let record = MailboxKeysRecord::from_public(&epoch, None, "2026-11-07T00:00:00.000Z".into());
    let value = serde_json::to_value(&record).unwrap();
    let cid = publish_record_proof(did, labyrinth::records::nsid::MAILBOX_KEYS, "self", &value);
    publishMailboxKeys(did, &serde_json::to_string(&record).unwrap(), &cid, own_pds);
    if ds_head {
        let head = EpochPublicDef::from_public(&epoch);
        publishEpochHead(did, &serde_json::to_string(&head).unwrap());
    }
    (epoch, keys)
}

/// Epoch 0 of `did`, attested by its device, as `mailboxKeys/self` (on the own PDS or behind
/// the relay) and, with `ds_head`, as its `mls-ds` head.
fn publish_epoch(
    did: &str,
    device: &SignatureKeyPair,
    seed: u8,
    own_pds: bool,
    ds_head: bool,
) -> (EpochPublic, MailboxKeys) {
    publish_epoch_seq(did, device, 0, None, seed, own_pds, ds_head)
}

fn sequencer_key() -> p256::ecdsa::SigningKey {
    common_sequencer_key(1)
}

/// Queue Alice's own sequenced send at seq 2 in her account database.
fn queue_own_send(
    alice: &str,
    bob: &str,
    signer: &SignatureKeyPair,
    cid: &str,
    mid: &str,
) -> QueuedLabyrinthArchivePayload {
    queue_own_send_with_frame(
        alice,
        bob,
        signer,
        cid,
        mid,
        2,
        TEXT,
        chat_wire::canonical_labyrinth_frame_json(TEXT),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_queued_own_send(
    alice: &str,
    bob: &str,
    signer: &SignatureKeyPair,
    cid: &str,
    mid: &str,
    seq: u64,
    display: &str,
    frame: String,
) -> QueuedLabyrinthArchivePayload {
    let nonce = [7u8; 32];
    let commitment =
        PrivateMessageAadEnvelope::for_payload(&nonce, frame.as_bytes()).archive_commitment;
    let signer_pk: [u8; 32] = signer.public().try_into().unwrap();
    let transcript = labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
        alice,
        ALICE_DEVICE,
        &signer_pk,
        cid,
        mid,
        &commitment,
    );
    let attestation = OriginalSenderArchiveAttestationEnvelope {
        sender_did: alice.into(),
        sender_device_id: ALICE_DEVICE.into(),
        sender_transport_public_key: signer.public().to_vec(),
        signature: signer.sign(&transcript).unwrap(),
    };
    let group_id = vec![9u8; 32];
    let issued_at_ms = js_sys::Date::now() as i64;
    let signed = sign_sequencer_receipt(
        &sequencer_key(),
        &expected_receipt_key_id(SEQUENCER),
        &SequencerReceiptPayload {
            sequencer_did: SEQUENCER.into(),
            conversation_id: cid.into(),
            group_id: group_id.clone(),
            epoch: 1,
            sender_device_did_url: format!("{alice}#{ALICE_DEVICE}"),
            entry_id: mid.into(),
            archive_commitment: commitment,
            seq,
            issued_at_ms,
        },
    )
    .unwrap();
    let receipt = json!({
        "sequencerDid": SEQUENCER, "conversationId": cid, "generation": 0,
        "groupId": STANDARD.encode(&group_id), "epoch": 1, "senderDid": alice,
        "senderDeviceId": ALICE_DEVICE, "entryId": mid,
        "archiveCommitment": STANDARD.encode(commitment), "seq": seq, "issuedAtMs": issued_at_ms,
        "kid": signed.key_id, "signature": STANDARD.encode(signed.signature),
    });
    let sec1 = sequencer_key().verifying_key().to_encoded_point(false);
    let (_, _, archived_receipt) = chat_wire::parse_and_verify_i13_sequencer_receipt(
        &receipt,
        sec1.as_bytes(),
        SEQUENCER,
        cid,
        &group_id,
        1,
        mid,
        mid,
        &commitment,
        Some(&attestation),
    )
    .unwrap();
    QueuedLabyrinthArchivePayload {
        version: 1,
        message_id: mid.into(),
        conversation_id: cid.into(),
        group_id_hex: hex::encode(&group_id),
        epoch: 1,
        expected_member_dids: vec![alice.into(), bob.into()],
        seq: seq as i64,
        sender_did: alice.into(),
        sender_device_id: ALICE_DEVICE.into(),
        sequencer_did: SEQUENCER.into(),
        space_uri: None,
        plaintext_json: display.into(),
        labyrinth_frame_json: frame,
        mls_ciphertext_b64: String::new(),
        frame_nonce_b64: Some(STANDARD.encode(nonce)),
        sequencer_receipt_json: Some(archived_receipt),
        original_sender_attestation_json: Some(serde_json::to_string(&attestation).unwrap()),
        created_at_ms: issued_at_ms,
    }
}

#[allow(clippy::too_many_arguments)]
fn queue_own_send_with_frame(
    alice: &str,
    bob: &str,
    signer: &SignatureKeyPair,
    cid: &str,
    mid: &str,
    seq: u64,
    display: &str,
    frame: String,
) -> QueuedLabyrinthArchivePayload {
    let queued = build_queued_own_send(alice, bob, signer, cid, mid, seq, display, frame);
    account_db(alice)
        .write_tx(|tx| {
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: mid.into(),
                conversation_id: cid.into(),
                group_id_hex: queued.group_id_hex.clone(),
                seq: seq as i64,
                payload_bytes: serde_json::to_vec(&queued).unwrap(),
                created_at_ms: queued.created_at_ms,
            })
        })
        .unwrap();
    queued
}

fn space_writes() -> Vec<Value> {
    serde_json::from_str(&spaceWrites()).unwrap()
}

fn queued_rows(did: &str) -> usize {
    account_db(did)
        .backend()
        .list_labyrinth_queue(None, 10)
        .unwrap()
        .len()
}

/// An older queue row can reach flush without the new enqueue gate. Its authenticated sender
/// veto must still prevent MEK distribution and the Space write.
#[wasm_bindgen_test]
async fn flush_drops_sender_veto_before_archive_write() {
    let _fetch = install();
    let (alice, bob) = (did("archivevetoalice"), did("archivevetobob"));
    let cid = "00000000-0000-4000-8000-0000000c0011";
    let mid = "00000000-0000-4000-8000-0000000d0011";
    let (alice_signer, _) = enroll(&alice, &bob).await;
    let frame = json!({
        "version": 1,
        "messageType": "system",
        "text": "History backup turned off",
        "historyBackupChange": false,
        "backupPolicy": 1,
        "noBackup": true,
    })
    .to_string();
    queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        cid,
        mid,
        2,
        &frame,
        frame.clone(),
    );

    let client = open(&alice, ALICE_DEVICE).await;
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 0);
    drop(client);
    assert_eq!(queued_rows(&alice), 0);
    assert!(space_writes().is_empty());
}

/// A locally retained, sequenced off decision also vetoes an unflagged old queue row.
#[wasm_bindgen_test]
async fn flush_drops_queue_row_after_sequenced_policy_off() {
    let _fetch = install();
    let (alice, bob) = (did("archiveflipalice"), did("archiveflipbob"));
    let cid = "00000000-0000-4000-8000-0000000c0012";
    let mid = "00000000-0000-4000-8000-0000000d0012";
    let (alice_signer, _) = enroll(&alice, &bob).await;
    queue_own_send(&alice, &bob, &alice_signer, cid, mid);
    account_db(&alice)
        .write_tx(|tx| {
            tx.put_account_meta(
                &format!("archive.policy.flips:{cid}"),
                r#"[{"seq":1,"enabled":false}]"#,
                js_sys::Date::now() as i64,
            )
        })
        .unwrap();

    let client = open(&alice, ALICE_DEVICE).await;
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 0);
    drop(client);
    assert_eq!(queued_rows(&alice), 0);
    assert!(space_writes().is_empty());
}

/// Creation-time queue order may put a later message before an older off control. Flush must
/// process the policy before it decides to archive either message.
#[wasm_bindgen_test]
async fn flush_observes_all_queued_opt_outs_before_selecting_rows() {
    let _fetch = install();
    let (alice, bob) = (did("archiveorderalice"), did("archiveorderbob"));
    let cid = "00000000-0000-4000-8000-0000000c0013";
    let message_id = "00000000-0000-4000-8000-0000000d0013";
    let control_id = "00000000-0000-4000-8000-0000000d0014";
    let (alice_signer, _) = enroll(&alice, &bob).await;
    let normal = queue_own_send(&alice, &bob, &alice_signer, cid, message_id);
    let frame = json!({
        "version": 1, "messageType": "system", "text": "History backup turned off",
        "historyBackupChange": false, "backupPolicy": 1, "noBackup": true,
    })
    .to_string();
    let control = queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        cid,
        control_id,
        1,
        &frame,
        frame.clone(),
    );
    account_db(&alice)
        .write_tx(|tx| {
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: control_id.into(),
                conversation_id: cid.into(),
                group_id_hex: control.group_id_hex.clone(),
                seq: 1,
                payload_bytes: serde_json::to_vec(&control).unwrap(),
                created_at_ms: normal.created_at_ms + 1,
            })
        })
        .unwrap();

    let client = open(&alice, ALICE_DEVICE).await;
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 0);
    drop(client);
    assert_eq!(queued_rows(&alice), 0);
    assert!(space_writes().is_empty());
}

/// Even without a `stored_roster`, a queued `historyBackupChange: false` opt-out control frame
/// must still tighten the conversation's archive policy during flush so later messages remain
/// unarchived (`observe_frame_tighten_only` parity with core).
#[wasm_bindgen_test]
async fn flush_respects_queued_opt_out_without_stored_roster() {
    let _fetch = install();
    let (alice, bob) = (did("archivenorosteralice"), did("archivenorosterbob"));
    let cid = "00000000-0000-4000-8000-0000000c0018";
    let message_id = "00000000-0000-4000-8000-0000000d0018";
    let control_id = "00000000-0000-4000-8000-0000000d0019";
    let (alice_signer, bob_signer) = enroll(&alice, &bob).await;
    publish_epoch(&alice, &alice_signer, 1, true, true);
    publish_epoch(&bob, &bob_signer, 2, false, true);
    let normal = queue_own_send(&alice, &bob, &alice_signer, cid, message_id);
    let frame = json!({
        "version": 1, "messageType": "system", "text": "History backup turned off",
        "historyBackupChange": false, "backupPolicy": 1, "noBackup": true,
    })
    .to_string();
    let control = queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        cid,
        control_id,
        1,
        &frame,
        frame.clone(),
    );
    account_db(&alice)
        .write_tx(|tx| {
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: control_id.into(),
                conversation_id: cid.into(),
                group_id_hex: control.group_id_hex.clone(),
                seq: 1,
                payload_bytes: serde_json::to_vec(&control).unwrap(),
                created_at_ms: normal.created_at_ms + 1,
            })
        })
        .unwrap();

    let client = open(&alice, ALICE_DEVICE).await;
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 0);
    drop(client);
    assert_eq!(queued_rows(&alice), 0);
    assert!(space_writes().is_empty());
    let flips_raw = account_db(&alice)
        .backend()
        .get_account_meta(&format!("archive.policy.flips:{cid}"))
        .unwrap()
        .expect("queued opt-out must record archive.policy.flips even without stored_roster");
    let flips: Value = serde_json::from_str(&flips_raw).unwrap();
    assert_eq!(
        flips
            .as_array()
            .and_then(|arr| arr.last())
            .and_then(|f| f["enabled"].as_bool()),
        Some(false)
    );
}

/// During queue flush, `observe_frame_tighten_only` must never loosen an already-off policy from
/// a queued `historyBackupChange: true` frame, leaving subsequent messages unarchived.
#[wasm_bindgen_test]
async fn flush_does_not_loosen_policy_from_queued_opt_in() {
    let _fetch = install();
    let (alice, bob) = (did("archiveoptinalice"), did("archiveoptinbob"));
    let cid = "00000000-0000-4000-8000-0000000c0019";
    let message_id = "00000000-0000-4000-8000-0000000d001a";
    let control_id = "00000000-0000-4000-8000-0000000d001b";
    let (alice_signer, bob_signer) = enroll(&alice, &bob).await;
    publish_epoch(&alice, &alice_signer, 1, true, true);
    publish_epoch(&bob, &bob_signer, 2, false, true);
    let normal = queue_own_send(&alice, &bob, &alice_signer, cid, message_id);
    let frame = json!({
        "version": 1, "messageType": "system", "text": "History backup turned on",
        "historyBackupChange": true, "backupPolicy": 1, "noBackup": true,
    })
    .to_string();
    let control = queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        cid,
        control_id,
        2,
        &frame,
        frame.clone(),
    );
    account_db(&alice)
        .write_tx(|tx| {
            tx.put_account_meta(
                &format!("archive.policy.flips:{cid}"),
                &json!([{ "seq": 1, "enabled": false }]).to_string(),
                normal.created_at_ms,
            )?;
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: control_id.into(),
                conversation_id: cid.into(),
                group_id_hex: control.group_id_hex.clone(),
                seq: 2,
                payload_bytes: serde_json::to_vec(&control).unwrap(),
                created_at_ms: normal.created_at_ms + 1,
            })
        })
        .unwrap();

    let client = open(&alice, ALICE_DEVICE).await;
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 0);
    drop(client);
    assert_eq!(queued_rows(&alice), 0);
    assert!(space_writes().is_empty());
}

#[wasm_bindgen_test]
async fn flush_stops_before_writing_when_policy_queue_row_is_malformed() {
    let _fetch = install();
    let (alice, bob) = (did("archivemalformedalice"), did("archivemalformedbob"));
    let cid = "00000000-0000-4000-8000-0000000c0014";
    let mid = "00000000-0000-4000-8000-0000000d0015";
    let (alice_signer, _) = enroll(&alice, &bob).await;
    let normal = queue_own_send(&alice, &bob, &alice_signer, cid, mid);
    account_db(&alice)
        .write_tx(|tx| {
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: "00000000-0000-4000-8000-0000000d0016".into(),
                conversation_id: cid.into(),
                group_id_hex: normal.group_id_hex,
                seq: 1,
                payload_bytes: b"{}".to_vec(),
                created_at_ms: normal.created_at_ms + 1,
            })
        })
        .unwrap();

    let client = open(&alice, ALICE_DEVICE).await;
    assert!(client.flush_labyrinth_queue().await.is_err());
    drop(client);
    assert_eq!(queued_rows(&alice), 2);
    assert!(space_writes().is_empty());
}

/// Fails before the fix: the flush sealed the batch under a local random `convo_sender_mek:`
/// secret and wrote no `blue.catbird.partridge.mek` record, so no member could ever open it.
#[wasm_bindgen_test]
async fn flush_distributes_a_transport_mek_every_member_epoch_opens() {
    let _fetch = install();
    let (alice, bob) = (did("archivemekalice"), did("archivemekbob"));
    let cid = "00000000-0000-4000-8000-0000000c0001";
    let mid = "00000000-0000-4000-8000-0000000d0001";
    let (alice_signer, bob_signer) = enroll(&alice, &bob).await;
    let (alice_epoch, _) = publish_epoch(&alice, &alice_signer, 1, true, true);
    let (bob_epoch, bob_keys) = publish_epoch(&bob, &bob_signer, 2, false, true);
    let queued = queue_own_send(&alice, &bob, &alice_signer, cid, mid);
    let resolve_calls_before = callCount("com.atproto.identity.resolveDid");

    let mut client = open(&alice, ALICE_DEVICE).await;
    for (fault_did, fault) in [(&bob, "malformed"), (&alice, "missing_atproto")] {
        publish_did_document(fault_did);
        faultDidDoc(fault_did, fault);
        assert!(
            client.flush_labyrinth_queue().await.is_err(),
            "a {fault} DID document must fail closed"
        );
        drop(client);
        assert_eq!(queued_rows(&alice), 1);
        assert!(space_writes().is_empty());
        client = open(&alice, ALICE_DEVICE).await;
    }
    publish_did_document(&alice);
    publish_did_document(&bob);
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 1);
    assert_eq!(
        callCount("com.atproto.identity.resolveDid"),
        resolve_calls_before
    );
    drop(client);

    let writes = space_writes();
    let space = format!("at:space/{SEQUENCER}/blue.catbird.partridge.conversation/{cid}-0");
    let created: Vec<_> = writes
        .iter()
        .map(|w| {
            (
                w["space"].as_str().unwrap(),
                w["repo"].as_str().unwrap(),
                w["writes"][0]["collection"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        created,
        [
            (space.as_str(), alice.as_str(), "blue.catbird.partridge.mek"),
            (
                space.as_str(),
                alice.as_str(),
                "blue.catbird.partridge.batch"
            ),
        ]
    );

    let wire: MekDistribution =
        serde_json::from_value(writes[0]["writes"][0]["value"].clone()).unwrap();
    let (record, _) = wire.to_record().unwrap();
    let recipients: Vec<_> = record
        .recipients
        .iter()
        .map(|r| (r.did.as_str(), r.recipient_epoch_head))
        .collect();
    assert_eq!(
        recipients,
        [
            (alice.as_str(), alice_epoch.head),
            (bob.as_str(), bob_epoch.head)
        ]
    );
    let mek = labyrinth::mek::open(&record, &bob, &bob_epoch, &bob_keys, None).unwrap();

    let batch: Batch = serde_json::from_value(writes[1]["writes"][0]["value"].clone()).unwrap();
    let sealed = batch.to_messages().unwrap();
    assert_eq!(sealed.len(), 1);
    assert_eq!(sealed[0].mek_id, record.mek_id);
    let (nonce, frame, binding) =
        labyrinth::message::open_sender_committed_with_binding(&sealed[0], cid, &mek, Some(&space))
            .unwrap();
    let binding = binding.expect("browser writes v6");
    assert_eq!(binding.sender_did, alice);
    assert_eq!(binding.mls_group_id, vec![9u8; 32]);
    assert_eq!(binding.mls_epoch, 1);
    assert!(labyrinth::message::open_sender_committed_with_binding(
        &sealed[0],
        cid,
        &mek,
        Some("different")
    )
    .is_err());
    assert_eq!(STANDARD.encode(nonce), queued.frame_nonce_b64.unwrap());
    assert_eq!(frame, queued.labyrinth_frame_json.into_bytes());
    assert_eq!(queued_rows(&alice), 0);
}

/// Fails before the fix: the flush never consulted a directory, so it wrote the batch and
/// dequeued the row. Bob's epoch is on his PDS but `mls-ds` has no head for it; one source is
/// not evidence ([CB-28], [CB-29]), so nothing is written and the row stays queued.
#[wasm_bindgen_test]
async fn flush_refuses_a_single_source_epoch_and_keeps_the_row() {
    let _fetch = install();
    let (alice, bob) = (did("archivesinglealice"), did("archivesinglebob"));
    let cid = "00000000-0000-4000-8000-0000000c0002";
    let mid = "00000000-0000-4000-8000-0000000d0002";
    let (alice_signer, bob_signer) = enroll(&alice, &bob).await;
    publish_epoch(&alice, &alice_signer, 3, true, true);
    publish_epoch(&bob, &bob_signer, 4, false, false);
    queue_own_send(&alice, &bob, &alice_signer, cid, mid);

    let client = open(&alice, ALICE_DEVICE).await;
    assert!(client.flush_labyrinth_queue().await.is_err());
    drop(client);

    assert!(space_writes().is_empty());
    assert_eq!(queued_rows(&alice), 1);
}

#[wasm_bindgen_test]
async fn replenishment_publishes_the_stored_leaf_floor_and_refuses_corruption() {
    use catbird_mls::client::partridge_leaf_ext as floors;
    use openmls::prelude::tls_codec::Deserialize as _;
    use openmls_traits::OpenMlsProvider;

    let _fetch = install();
    let (alice, bob) = (did("flooralice"), did("floorbob"));
    let _ = enroll(&alice, &bob).await;
    let floor = floors::PartridgeEpochFloorExt {
        genesis_id: [4; 16],
        epoch_floor: 7,
        epoch_pk_hash: [5; 32],
    };
    let set = |value: &str| {
        account_db(&alice)
            .write_tx(|tx| {
                tx.put_account_meta(&floors::partridge_leaf_ext_snapshot_key(&alice), value, 1)
            })
            .unwrap()
    };
    set(&floors::encode_partridge_leaf_ext_snapshot(&floor).unwrap());
    let client = open(&alice, ALICE_DEVICE).await;
    client.replenish_key_packages(1).await.unwrap();
    let msg =
        openmls::prelude::MlsMessageIn::tls_deserialize_exact(STANDARD.decode(lastKey()).unwrap())
            .unwrap();
    let openmls::prelude::MlsMessageBodyIn::KeyPackage(kp) = msg.extract() else {
        panic!("expected key package")
    };
    let provider = openmls_libcrux_crypto::Provider::new().unwrap();
    let validated = kp
        .validate(provider.crypto(), openmls::prelude::ProtocolVersion::Mls10)
        .unwrap();
    assert_eq!(
        floors::extract_leaf_partridge_epoch_floor(validated.leaf_node()).unwrap(),
        Some(floor)
    );
    drop(client);
    set("damaged");
    let client = open(&alice, ALICE_DEVICE).await;
    assert!(client.replenish_key_packages(1).await.is_err());
}

#[wasm_bindgen_test]
async fn flush_holds_old_mailbox_epoch_before_distributing_a_key() {
    let _fetch = install();
    let (alice, bob) = (did("oldalice"), did("oldbob"));
    let cid = "00000000-0000-4000-8000-0000000c013a";
    let mid = "00000000-0000-4000-8000-0000000d013a";
    let (alice_signer, bob_signer) = enroll(&alice, &bob).await;
    publish_epoch(&alice, &alice_signer, 1, true, true);
    publish_epoch(&bob, &bob_signer, 2, false, true);
    queue_own_send(&alice, &bob, &alice_signer, cid, mid);
    account_db(&alice)
        .write_tx(|tx| {
            tx.put_account_meta(
                &catbird_mls::client::partridge_witness_epoch_floor_key(&bob),
                "1",
                1,
            )
        })
        .unwrap();
    let client = open(&alice, ALICE_DEVICE).await;
    let error = client.flush_labyrinth_queue().await.unwrap_err();
    assert!(
        catbird_mls_web::wasm_error::js_error_diagnostic(&error)
            .to_lowercase()
            .contains("rolled back"),
        "{error:?}"
    );
    drop(client);
    assert_eq!(queued_rows(&alice), 1);
    assert!(space_writes().is_empty());
}

#[wasm_bindgen_test]
async fn flush_caches_peer_floors_invalidates_on_epoch_change_and_acks() {
    use catbird_mls::client::partridge_leaf_ext as floors;
    use catbird_mls::storage::{ConversationRow, OpenMlsKvProvider, OpenMlsKvStorage};
    use openmls::prelude::{
        BasicCredential, CredentialWithKey, GroupId, KeyPackage, MlsGroup, MlsGroupCreateConfig,
        MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, StagedWelcome,
    };
    use openmls_traits::OpenMlsProvider as _;

    let _fetch = install();
    let (alice, bob) = (did("cacheflooralice"), did("cachefloorbob"));
    let cid = "00000000-0000-4000-8000-0000000c0140";
    let mid1 = "00000000-0000-4000-8000-0000000d0141";
    let mid2 = "00000000-0000-4000-8000-0000000d0142";
    let mid3 = "00000000-0000-4000-8000-0000000d0143";
    let (alice_signer, bob_signer) = enroll(&alice, &bob).await;
    publish_epoch(&alice, &alice_signer, 11, true, true);
    let (bob_epoch, _) = publish_epoch(&bob, &bob_signer, 12, false, true);

    // Build a real 2-member MLS group where Bob's leaf carries 0xFF02 floor = 0, matching bob_epoch.
    let cs = catbird_mls::CLEAN_CHAT_CIPHERSUITE;
    let group_id_bytes = vec![0x42u8; 32];
    let bob_genesis = floors::derive_partridge_genesis_id(&bob_epoch.head);
    let bob_floor_v0 = floors::PartridgeEpochFloorExt {
        genesis_id: bob_genesis,
        epoch_floor: 0,
        epoch_pk_hash: floors::derive_partridge_epoch_pk_hash(&bob_epoch.keys.enc.to_bytes()),
    };
    let bob_floor_v5 = floors::PartridgeEpochFloorExt {
        genesis_id: bob_genesis,
        epoch_floor: 5,
        epoch_pk_hash: [0x99u8; 32],
    };

    let bob_provider = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_cred = CredentialWithKey {
        credential: BasicCredential::new(format!("{bob}#{BOB_DEVICE}").into_bytes()).into(),
        signature_key: bob_signer.public().into(),
    };
    let bob_kp_bundle =
        floors::apply_partridge_leaf_ext_to_kp_builder(KeyPackage::builder(), Some(&bob_floor_v0))
            .unwrap()
            .build(cs, &bob_provider, &bob_signer, bob_cred.clone())
            .unwrap();
    let bob_kp_in = bob_kp_bundle.key_package().clone();

    let alice_cred = CredentialWithKey {
        credential: BasicCredential::new(format!("{alice}#{ALICE_DEVICE}").into_bytes()).into(),
        signature_key: alice_signer.public().into(),
    };
    let create_cfg = floors::apply_partridge_leaf_ext_to_group_config_builder(
        MlsGroupCreateConfig::builder()
            .ciphersuite(cs)
            .use_ratchet_tree_extension(true),
        None,
    )
    .unwrap()
    .build();
    let welcome_msg = {
        let db = account_db(&alice);
        let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(db.backend())).unwrap();
        let mut alice_group = MlsGroup::new_with_group_id(
            &provider,
            &alice_signer,
            &create_cfg,
            GroupId::from_slice(&group_id_bytes),
            alice_cred,
        )
        .unwrap();
        let (_, welcome, _) = alice_group
            .add_members(&provider, &alice_signer, &[bob_kp_in])
            .unwrap();
        alice_group.merge_pending_commit(&provider).unwrap();
        let epoch_now = alice_group.epoch().as_u64() as i64;
        db.write_tx(|tx| {
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group_id_bytes.clone(),
                generation: 0,
                epoch: epoch_now,
                last_seq: 1,
                sequencer_did: SEQUENCER.to_string(),
                space_uri: Some(format!(
                    "at:space/{SEQUENCER}/blue.catbird.partridge.conversation/{cid}-0"
                )),
                title: None,
                unread_count: 0,
                updated_at_ms: 1,
            })
        })
        .unwrap();
        welcome
    };

    // Bob joins so he can later emit a self_update commit raising his 0xFF02 floor to 5.
    let join_cfg = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .build();
    let MlsMessageBodyIn::Welcome(welcome_in) = MlsMessageIn::from(welcome_msg).extract() else {
        panic!("expected welcome");
    };
    let mut bob_group = StagedWelcome::new_from_welcome(&bob_provider, &join_cfg, welcome_in, None)
        .unwrap()
        .into_group(&bob_provider)
        .unwrap();

    // Cold flush #1: loads MLS group once into peer_floor_cache, fetches directory, and sends ACK.
    queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        cid,
        mid1,
        1,
        TEXT,
        TEXT.to_string(),
    );
    let client = open(&alice, ALICE_DEVICE).await;
    assert_eq!(client.peer_floor_group_load_count(), 0);
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 1);
    assert_eq!(
        client.peer_floor_group_load_count(),
        1,
        "cold flush should load the active MLS group once into peer_floor_cache"
    );
    assert_eq!(
        ackedSeq(cid),
        1,
        "post-flush acknowledgeEntries must advance acked_seq once durable"
    );
    let head_calls_after_cold = callCount("blue.catbird.partridge.getEpochHead");
    let relay_calls_after_cold = callCount("blue.catbird.partridge.getMailboxKeysRecord");
    assert!(head_calls_after_cold >= 1);

    // Warm flush #2: zero MlsGroup::load calls and reuses bounded verified peer directory cache.
    {
        let db = WasmAccountDb::new(client.test_backend());
        db.write_tx(|tx| {
            let mut convo = tx.get_conversation(cid)?.unwrap();
            convo.last_seq = 2;
            tx.upsert_conversation(&convo)
        })
        .unwrap();
        let queued2 = build_queued_own_send(
            &alice,
            &bob,
            &alice_signer,
            cid,
            mid2,
            2,
            TEXT,
            TEXT.to_string(),
        );
        db.write_tx(|tx| {
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: mid2.into(),
                conversation_id: cid.into(),
                group_id_hex: queued2.group_id_hex.clone(),
                seq: 2,
                payload_bytes: serde_json::to_vec(&queued2).unwrap(),
                created_at_ms: queued2.created_at_ms,
            })
        })
        .unwrap();
    }
    assert_eq!(
        client
            .flush_labyrinth_queue_for_conversation(cid)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        client.peer_floor_group_load_count(),
        1,
        "warm flush must perform zero MlsGroup::load SQLite calls"
    );
    assert!(
        callCount("blue.catbird.partridge.getEpochHead") > head_calls_after_cold,
        "separate flushes must re-verify peer epoch heads fresh"
    );
    assert!(
        callCount("blue.catbird.partridge.getMailboxKeysRecord") > relay_calls_after_cold,
        "separate flushes must re-verify peer mailboxKeys records fresh"
    );
    let head_calls_after_warm = callCount("blue.catbird.partridge.getEpochHead");
    assert_eq!(
        ackedSeq(cid),
        2,
        "post-flush acknowledgeEntries must advance acked_seq to seq=2"
    );

    // MLS epoch change: Bob self-updates his leaf with 0xFF02 floor = 5; Alice merges commit and
    // advances convo.epoch. Next flush must recompute the cached floor, evict stale directory
    // cache, re-fetch fresh, and reject Bob's rolled-back epoch (seq 0 < floor 5).
    let leaf_params = floors::leaf_node_parameters_for_partridge(Some(&bob_floor_v5)).unwrap();
    let (commit_out, _, _) = bob_group
        .self_update(&bob_provider, &bob_signer, leaf_params)
        .unwrap()
        .into_contents();
    bob_group.merge_pending_commit(&bob_provider).unwrap();
    let commit_in = MlsMessageIn::from(commit_out)
        .try_into_protocol_message()
        .unwrap();
    {
        let db = WasmAccountDb::new(client.test_backend());
        let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(db.backend())).unwrap();
        let mut alice_group =
            MlsGroup::load(provider.storage(), &GroupId::from_slice(&group_id_bytes))
                .unwrap()
                .unwrap();
        let processed = alice_group.process_message(&provider, commit_in).unwrap();
        let openmls::prelude::ProcessedMessageContent::StagedCommitMessage(staged) =
            processed.into_content()
        else {
            panic!("expected staged commit");
        };
        alice_group.merge_staged_commit(&provider, *staged).unwrap();
        let next_epoch = alice_group.epoch().as_u64() as i64;
        let queued3 = build_queued_own_send(
            &alice,
            &bob,
            &alice_signer,
            cid,
            mid3,
            3,
            TEXT,
            TEXT.to_string(),
        );
        db.write_tx(|tx| {
            let mut convo = tx.get_conversation(cid)?.unwrap();
            convo.epoch = next_epoch;
            convo.last_seq = 3;
            tx.upsert_conversation(&convo)?;
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: mid3.into(),
                conversation_id: cid.into(),
                group_id_hex: queued3.group_id_hex.clone(),
                seq: 3,
                payload_bytes: serde_json::to_vec(&queued3).unwrap(),
                created_at_ms: queued3.created_at_ms,
            })
        })
        .unwrap();
    }

    let err = client.flush_labyrinth_queue().await.unwrap_err();
    assert!(
        catbird_mls_web::wasm_error::js_error_diagnostic(&err)
            .to_lowercase()
            .contains("rolled back"),
        "MLS epoch change must invalidate cached floor and reject rolled-back epoch: {err:?}"
    );
    assert_eq!(
        client.peer_floor_group_load_count(),
        2,
        "MLS epoch change must trigger exactly one MlsGroup::load recomputation"
    );
    assert!(
        callCount("blue.catbird.partridge.getEpochHead") > head_calls_after_warm,
        "next flush must verify peer directory fresh before rejecting rolled-back epoch"
    );
    assert_eq!(
        ackedSeq(cid),
        2,
        "I14: unflushed seq=3 must remain clamped out of acknowledgeEntries"
    );
    drop(client);
    assert_eq!(queued_rows(&alice), 1);
}

#[wasm_bindgen_test]
async fn flush_re_verifies_peer_mailbox_rotation_and_device_revocation_without_epoch_change() {
    use catbird_mls::client::partridge_leaf_ext as floors;
    use catbird_mls::storage::{ConversationRow, OpenMlsKvProvider, OpenMlsKvStorage};
    use openmls::prelude::{
        BasicCredential, CredentialWithKey, GroupId, KeyPackage, MlsGroup, MlsGroupCreateConfig,
    };

    let _fetch = install();
    let (alice, bob) = (did("rotationalice"), did("rotationbob"));
    let cid = "00000000-0000-4000-8000-0000000c0150";
    let mid1 = "00000000-0000-4000-8000-0000000d0151";
    let mid2 = "00000000-0000-4000-8000-0000000d0152";
    let mid3 = "00000000-0000-4000-8000-0000000d0153";
    let (alice_signer, bob_signer) = enroll(&alice, &bob).await;
    publish_epoch(&alice, &alice_signer, 21, true, true);
    let (bob_epoch_0, bob_keys_0) = publish_epoch(&bob, &bob_signer, 22, false, true);

    // Build a real 2-member MLS group whose local epoch stays UNCHANGED across all flushes.
    let cs = catbird_mls::CLEAN_CHAT_CIPHERSUITE;
    let group_id_bytes = vec![0x55u8; 32];
    let bob_genesis = floors::derive_partridge_genesis_id(&bob_epoch_0.head);
    let bob_floor_v0 = floors::PartridgeEpochFloorExt {
        genesis_id: bob_genesis,
        epoch_floor: 0,
        epoch_pk_hash: floors::derive_partridge_epoch_pk_hash(&bob_epoch_0.keys.enc.to_bytes()),
    };
    let bob_provider = openmls_libcrux_crypto::Provider::new().unwrap();
    let bob_cred = CredentialWithKey {
        credential: BasicCredential::new(format!("{bob}#{BOB_DEVICE}").into_bytes()).into(),
        signature_key: bob_signer.public().into(),
    };
    let bob_kp =
        floors::apply_partridge_leaf_ext_to_kp_builder(KeyPackage::builder(), Some(&bob_floor_v0))
            .unwrap()
            .build(cs, &bob_provider, &bob_signer, bob_cred)
            .unwrap()
            .key_package()
            .clone();
    let alice_cred = CredentialWithKey {
        credential: BasicCredential::new(format!("{alice}#{ALICE_DEVICE}").into_bytes()).into(),
        signature_key: alice_signer.public().into(),
    };
    let create_cfg = floors::apply_partridge_leaf_ext_to_group_config_builder(
        MlsGroupCreateConfig::builder()
            .ciphersuite(cs)
            .use_ratchet_tree_extension(true),
        None,
    )
    .unwrap()
    .build();
    let space = format!("at:space/{SEQUENCER}/blue.catbird.partridge.conversation/{cid}-0");
    {
        let db = account_db(&alice);
        let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(db.backend())).unwrap();
        let mut alice_group = MlsGroup::new_with_group_id(
            &provider,
            &alice_signer,
            &create_cfg,
            GroupId::from_slice(&group_id_bytes),
            alice_cred,
        )
        .unwrap();
        alice_group
            .add_members(&provider, &alice_signer, &[bob_kp])
            .unwrap();
        alice_group.merge_pending_commit(&provider).unwrap();
        let epoch_now = alice_group.epoch().as_u64() as i64;
        db.write_tx(|tx| {
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.to_string(),
                group_id: group_id_bytes.clone(),
                generation: 0,
                epoch: epoch_now,
                last_seq: 1,
                sequencer_did: SEQUENCER.to_string(),
                space_uri: Some(space.clone()),
                title: None,
                unread_count: 0,
                updated_at_ms: 1,
            })
        })
        .unwrap();
    }

    // Flush #1: distributes MEK #1 wrapped to Bob's epoch 0.
    queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        cid,
        mid1,
        1,
        TEXT,
        TEXT.to_string(),
    );
    let client = open(&alice, ALICE_DEVICE).await;
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 1);
    assert_eq!(client.peer_floor_group_load_count(), 1);
    assert_eq!(ackedSeq(cid), 1);

    let writes_after_1: Vec<Value> = serde_json::from_str(&spaceWrites()).unwrap();
    assert_eq!(writes_after_1.len(), 2, "flush #1 writes MEK #1 + Batch #1");
    let wire1: MekDistribution =
        serde_json::from_value(writes_after_1[0]["writes"][0]["value"].clone()).unwrap();
    let (record1, _) = wire1.to_record().unwrap();
    let mek1 = labyrinth::mek::open(&record1, &bob, &bob_epoch_0, &bob_keys_0, None).unwrap();
    let batch1: Batch =
        serde_json::from_value(writes_after_1[1]["writes"][0]["value"].clone()).unwrap();
    let sealed1 = batch1.to_messages().unwrap();
    assert_eq!(sealed1[0].mek_id, record1.mek_id);
    assert!(
        labyrinth::message::open_sender_committed_with_binding(
            &sealed1[0],
            cid,
            &mek1,
            Some(&space)
        )
        .is_ok(),
        "Bob must open batch #1 with epoch 0 keys"
    );

    // Peer update #1 (local MLS group epoch UNCHANGED): Bob independently rotates his mailbox to
    // epoch 1. Flush #2 must re-fetch Bob's directory fresh, keep peer_floor_cache warm (0 extra
    // MlsGroup::load calls), and wrap a new MEK #2 to Bob's rotated epoch 1 head.
    let (bob_epoch_1, bob_keys_1) = publish_epoch_seq(
        &bob,
        &bob_signer,
        1,
        Some((bob_epoch_0.head, &bob_keys_0)),
        22,
        false,
        true,
    );
    assert_ne!(bob_epoch_1.head, bob_epoch_0.head);
    {
        let db = WasmAccountDb::new(client.test_backend());
        db.write_tx(|tx| {
            let mut convo = tx.get_conversation(cid)?.unwrap();
            convo.last_seq = 2;
            tx.upsert_conversation(&convo)
        })
        .unwrap();
        let queued2 = build_queued_own_send(
            &alice,
            &bob,
            &alice_signer,
            cid,
            mid2,
            2,
            TEXT,
            TEXT.to_string(),
        );
        db.write_tx(|tx| {
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: mid2.into(),
                conversation_id: cid.into(),
                group_id_hex: queued2.group_id_hex.clone(),
                seq: 2,
                payload_bytes: serde_json::to_vec(&queued2).unwrap(),
                created_at_ms: queued2.created_at_ms,
            })
        })
        .unwrap();
    }
    assert_eq!(
        client
            .flush_labyrinth_queue_for_conversation(cid)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        client.peer_floor_group_load_count(),
        1,
        "local MLS group epoch did not change so peer_floor_cache must remain warm"
    );
    assert_eq!(ackedSeq(cid), 2);

    let writes_after_2: Vec<Value> = serde_json::from_str(&spaceWrites()).unwrap();
    assert_eq!(
        writes_after_2.len(),
        4,
        "flush #2 must distribute a fresh MEK #2 for Bob's rotated mailbox + Batch #2"
    );
    let wire2: MekDistribution =
        serde_json::from_value(writes_after_2[2]["writes"][0]["value"].clone()).unwrap();
    let (record2, _) = wire2.to_record().unwrap();
    assert_ne!(record2.mek_id, record1.mek_id);
    assert!(
        labyrinth::mek::open(&record2, &bob, &bob_epoch_0, &bob_keys_0, None).is_err(),
        "new MEK #2 must not be wrapped for Bob's rotated-out epoch 0"
    );
    let mek2 = labyrinth::mek::open(&record2, &bob, &bob_epoch_1, &bob_keys_1, None)
        .expect("Bob must open new MEK #2 with rotated epoch 1 keys");
    let batch2: Batch =
        serde_json::from_value(writes_after_2[3]["writes"][0]["value"].clone()).unwrap();
    let sealed2 = batch2.to_messages().unwrap();
    assert_eq!(sealed2[0].mek_id, record2.mek_id);
    assert!(
        labyrinth::message::open_sender_committed_with_binding(
            &sealed2[0],
            cid,
            &mek2,
            Some(&space)
        )
        .is_ok(),
        "Bob must open batch #2 with rotated epoch 1 MEK"
    );

    // Peer update #2 (local MLS group epoch STILL UNCHANGED): Bob's chat device record is removed
    // from PDS. Flush #3 must re-verify Bob's PDS device records fresh and refuse to distribute.
    deleteRecord(&format!("at://{bob}/blue.catbird.chat.device/{BOB_DEVICE}"));
    {
        let db = WasmAccountDb::new(client.test_backend());
        db.write_tx(|tx| {
            let mut convo = tx.get_conversation(cid)?.unwrap();
            convo.last_seq = 3;
            tx.upsert_conversation(&convo)
        })
        .unwrap();
        let queued3 = build_queued_own_send(
            &alice,
            &bob,
            &alice_signer,
            cid,
            mid3,
            3,
            TEXT,
            TEXT.to_string(),
        );
        db.write_tx(|tx| {
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: mid3.into(),
                conversation_id: cid.into(),
                group_id_hex: queued3.group_id_hex.clone(),
                seq: 3,
                payload_bytes: serde_json::to_vec(&queued3).unwrap(),
                created_at_ms: queued3.created_at_ms,
            })
        })
        .unwrap();
    }
    assert!(
        client
            .flush_labyrinth_queue_for_conversation(cid)
            .await
            .is_err(),
        "flush #3 must reject distribution once Bob's chat device is removed/revoked on PDS"
    );
    let writes_after_3: Vec<Value> = serde_json::from_str(&spaceWrites()).unwrap();
    assert_eq!(
        writes_after_3.len(),
        4,
        "rejected flush #3 must not write anything to Spaces"
    );
    assert_eq!(
        ackedSeq(cid),
        2,
        "I14: unflushed seq=3 must remain clamped out of acknowledgeEntries"
    );
    drop(client);
    assert_eq!(queued_rows(&alice), 1);
}

#[wasm_bindgen_test]
async fn flush_fails_closed_on_malformed_and_non_object_frame_json() {
    let _fetch = install();
    let (alice, bob) = (did("archivemalframealice"), did("archivemalframebob"));
    let (alice_signer, _) = enroll(&alice, &bob).await;

    for (cid, mid, bad_frame) in [
        (
            "00000000-0000-4000-8000-0000000c0201",
            "00000000-0000-4000-8000-0000000d0201",
            "{not-valid-json",
        ),
        (
            "00000000-0000-4000-8000-0000000c0202",
            "00000000-0000-4000-8000-0000000d0202",
            "[1, 2, 3]",
        ),
    ] {
        queue_own_send_with_frame(
            &alice,
            &bob,
            &alice_signer,
            cid,
            mid,
            1,
            TEXT,
            bad_frame.to_string(),
        );
    }

    let client = open(&alice, ALICE_DEVICE).await;
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 0);
    drop(client);

    assert_eq!(queued_rows(&alice), 0);
    assert!(space_writes().is_empty());
    // Both malformed and non-object frames must tighten policy (recording enabled=false).
    for cid in [
        "00000000-0000-4000-8000-0000000c0201",
        "00000000-0000-4000-8000-0000000c0202",
    ] {
        let raw = account_db(&alice)
            .backend()
            .get_account_meta(&format!("archive.policy.flips:{cid}"))
            .unwrap()
            .expect("malformed/non-object frame must record tightening flip");
        let flips: Vec<Value> = serde_json::from_str(&raw).unwrap();
        assert_eq!(flips, vec![json!({"seq": 1, "enabled": false})]);
    }
}

#[wasm_bindgen_test]
async fn flush_resolves_seq_zero_from_flips_and_empty_flips_from_group_metadata() {
    let _fetch = install();
    let (alice, bob) = (did("archivepolicyalice"), did("archivepolicybob"));
    let (alice_signer, _) = enroll(&alice, &bob).await;

    // Case 1: seq == 0 with non-empty flips log uses the latest flip without re-querying.
    let cid_seq_zero = "00000000-0000-4000-8000-0000000c0211";
    let mid_seq_zero = "00000000-0000-4000-8000-0000000d0211";
    let mut seq_zero_payload =
        queue_own_send(&alice, &bob, &alice_signer, cid_seq_zero, mid_seq_zero);
    seq_zero_payload.seq = 0;
    account_db(&alice)
        .write_tx(|tx| {
            tx.dequeue_labyrinth_item(mid_seq_zero)?;
            tx.enqueue_labyrinth_item(&LabyrinthQueueRow {
                item_id: mid_seq_zero.into(),
                conversation_id: cid_seq_zero.into(),
                group_id_hex: seq_zero_payload.group_id_hex.clone(),
                seq: 0,
                payload_bytes: serde_json::to_vec(&seq_zero_payload).unwrap(),
                created_at_ms: seq_zero_payload.created_at_ms,
            })?;
            tx.put_account_meta(
                &format!("archive.policy.flips:{cid_seq_zero}"),
                r#"[{"seq":1,"enabled":true},{"seq":2,"enabled":false}]"#,
                js_sys::Date::now() as i64,
            )
        })
        .unwrap();

    // Case 2: empty flips log falls back directly to group_metadata (`historyBackup: false`).
    let cid_meta = "00000000-0000-4000-8000-0000000c0212";
    let mid_meta = "00000000-0000-4000-8000-0000000d0212";
    queue_own_send(&alice, &bob, &alice_signer, cid_meta, mid_meta);
    account_db(&alice)
        .write_tx(|tx| {
            tx.upsert_group_metadata(&GroupMetadataRow {
                conversation_id: cid_meta.into(),
                metadata_version: 1,
                epoch: 1,
                title: None,
                description: None,
                avatar_setter_did: None,
                avatar_blob_cid: None,
                avatar_sym_key: None,
                avatar_sha256: None,
                avatar_mime_type: None,
                metadata_json: json!({
                    "v": 1,
                    "historyBackup": false
                })
                .to_string(),
                updated_at_ms: js_sys::Date::now() as i64,
            })
        })
        .unwrap();

    let client = open(&alice, ALICE_DEVICE).await;
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 0);
    drop(client);

    assert_eq!(queued_rows(&alice), 0);
    assert!(space_writes().is_empty());
}

/// A full first room used to consume the entire selection budget on every call,
/// even if its Space was unavailable and none of its rows could be committed.
async fn exercise_room_progress(first_count: usize, account: &str) {
    let _fetch = install();
    let (alice, bob) = (
        did(&format!("{account}alice")),
        did(&format!("{account}bob")),
    );
    let a = "00000000-0000-4000-8000-0000000c0231";
    let b = "00000000-0000-4000-8000-0000000c0232";
    let space =
        |cid: &str| format!("at:space/{SEQUENCER}/blue.catbird.partridge.conversation/{cid}-0");
    let (alice_signer, bob_signer) = enroll(&alice, &bob).await;
    publish_epoch(&alice, &alice_signer, 1, true, true);
    publish_epoch(&bob, &bob_signer, 2, false, true);
    let limit = catbird_mls_web::security_policy::LABYRINTH_FLUSH_PAGE_LIMIT;
    for seq in 1..=first_count {
        let mid = format!("00000000-0000-4000-8000-0000000d{seq:04x}");
        queue_own_send_with_frame(
            &alice,
            &bob,
            &alice_signer,
            a,
            &mid,
            seq as u64,
            TEXT,
            chat_wire::canonical_labyrinth_frame_json(TEXT),
        );
    }
    queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        b,
        "00000000-0000-4000-8000-0000000e0001",
        1,
        TEXT,
        chat_wire::canonical_labyrinth_frame_json(TEXT),
    );
    let client = open(&alice, ALICE_DEVICE).await;
    let queued = |cid: &str| {
        client
            .test_backend()
            .list_labyrinth_queue(Some(cid), limit + 1)
            .unwrap()
    };
    let pending_before = queued(a);
    assert_eq!(pending_before.len(), first_count);
    setUnavailableSpace(&space(a));
    assert!(client.flush_labyrinth_queue().await.is_err());
    if first_count == limit {
        assert_eq!(queued(b).len(), 1, "do not exceed the page budget");
        let attempts = space_writes();
        assert!(!attempts.is_empty());
        assert!(attempts.iter().all(|r| r["space"] == space(a)));
        // A targeted retry may only touch A. It cannot consume B's next turn.
        assert!(client
            .flush_labyrinth_queue_for_conversation(a)
            .await
            .is_err());
        assert_eq!(queued(b).len(), 1);
        assert!(client.flush_labyrinth_queue().await.is_err());
    }
    assert!(queued(b).is_empty(), "a healthy room must make progress");
    let pending_after = queued(a);
    assert_eq!(pending_after.len(), first_count);
    assert!(pending_before
        .iter()
        .zip(&pending_after)
        .all(|(x, y)| x.item_id == y.item_id
            && x.seq == y.seq
            && x.payload_bytes == y.payload_bytes));
    let batches = |cid: &str| {
        space_writes()
            .iter()
            .filter(|r| r["space"] == space(cid))
            .flat_map(|r| r["writes"].as_array().unwrap())
            .filter(|w| w["collection"] == "blue.catbird.partridge.batch")
            .count()
    };
    assert_eq!(batches(b), 1);
    assert_eq!(batches(a), 0);
    assert_eq!(ackedSeq(a), 0);
    setUnavailableSpace("");
    assert_eq!(
        client.flush_labyrinth_queue().await.unwrap() as usize,
        first_count
    );
    assert_eq!(batches(a), first_count);
    assert_eq!(batches(b), 1, "do not resend an uploaded room");
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 0);
    assert!(client
        .test_backend()
        .list_labyrinth_queue(None, 1)
        .unwrap()
        .is_empty());
}

#[wasm_bindgen_test]
async fn flush_fairness_partial_page_still_attempts_both_rooms() {
    exercise_room_progress(
        catbird_mls_web::security_policy::LABYRINTH_FLUSH_PAGE_LIMIT - 1,
        "partial",
    )
    .await;
}

#[wasm_bindgen_test]
async fn flush_fairness_full_failed_page_yields_to_the_next_room() {
    exercise_room_progress(
        catbird_mls_web::security_policy::LABYRINTH_FLUSH_PAGE_LIMIT,
        "saturated",
    )
    .await;
}

#[wasm_bindgen_test]
async fn flush_batches_multiple_items_into_one_apply_writes_request() {
    let _fetch = install();
    let (alice, bob) = (did("archivebatchalice"), did("archivebatchbob"));
    let cid = "00000000-0000-4000-8000-0000000c0221";
    let mid1 = "00000000-0000-4000-8000-0000000d0221";
    let mid2 = "00000000-0000-4000-8000-0000000d0222";
    let (alice_signer, bob_signer) = enroll(&alice, &bob).await;
    let _ = publish_epoch(&alice, &alice_signer, 1, true, true);
    let (bob_epoch, bob_keys) = publish_epoch(&bob, &bob_signer, 2, false, true);
    publish_did_document(&alice);
    publish_did_document(&bob);

    let frame1 = r#"{"text":"first batched message"}"#;
    let frame2 = r#"{"text":"second batched message"}"#;
    let q1 = queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        cid,
        mid1,
        1,
        frame1,
        frame1.to_string(),
    );
    let q2 = queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        cid,
        mid2,
        2,
        frame2,
        frame2.to_string(),
    );

    let client = open(&alice, ALICE_DEVICE).await;
    assert_eq!(client.flush_labyrinth_queue().await.unwrap(), 2);
    drop(client);

    let writes = space_writes();
    let space = format!("at:space/{SEQUENCER}/blue.catbird.partridge.conversation/{cid}-0");
    assert_eq!(
        writes.len(),
        2,
        "expected 1 MEK applyWrites + 1 batched batch applyWrites, got {}",
        writes.len()
    );
    assert_eq!(writes[0]["writes"].as_array().unwrap().len(), 1);
    assert_eq!(
        writes[0]["writes"][0]["collection"].as_str(),
        Some("blue.catbird.partridge.mek")
    );
    let batch_writes = writes[1]["writes"].as_array().unwrap();
    assert_eq!(batch_writes.len(), 2);
    assert_eq!(writes[1]["space"].as_str(), Some(space.as_str()));
    assert_eq!(writes[1]["repo"].as_str(), Some(alice.as_str()));

    let wire: MekDistribution =
        serde_json::from_value(writes[0]["writes"][0]["value"].clone()).unwrap();
    let (record, _) = wire.to_record().unwrap();
    let mek = labyrinth::mek::open(&record, &bob, &bob_epoch, &bob_keys, None).unwrap();

    for (write_item, expected) in batch_writes.iter().zip([q1, q2]) {
        assert_eq!(
            write_item["collection"].as_str(),
            Some("blue.catbird.partridge.batch")
        );
        let batch: Batch = serde_json::from_value(write_item["value"].clone()).unwrap();
        let sealed = batch.to_messages().unwrap();
        assert_eq!(sealed.len(), 1);
        let (nonce, frame, _) = labyrinth::message::open_sender_committed_with_binding(
            &sealed[0],
            cid,
            &mek,
            Some(&space),
        )
        .unwrap();
        assert_eq!(STANDARD.encode(nonce), expected.frame_nonce_b64.unwrap());
        assert_eq!(frame, expected.labyrinth_frame_json.into_bytes());
    }
    assert_eq!(queued_rows(&alice), 0);
}

#[wasm_bindgen_test]
async fn flush_record_already_exists_parses_rkey_and_runs_readback_verification() {
    let _fetch = install();
    let (alice, bob) = (did("archiveexistsalice"), did("archiveexistsbob"));
    let cid = "00000000-0000-4000-8000-0000000c0231";
    let mid1 = "00000000-0000-4000-8000-0000000d0231";
    let mid2 = "00000000-0000-4000-8000-0000000d0232";
    let (alice_signer, bob_signer) = enroll(&alice, &bob).await;
    let _ = publish_epoch(&alice, &alice_signer, 1, true, true);
    let _ = publish_epoch(&bob, &bob_signer, 2, false, true);
    publish_did_document(&alice);
    publish_did_document(&bob);

    queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        cid,
        mid1,
        1,
        TEXT,
        TEXT.to_string(),
    );
    queue_own_send_with_frame(
        &alice,
        &bob,
        &alice_signer,
        cid,
        mid2,
        2,
        TEXT,
        TEXT.to_string(),
    );

    // Fail the combined 2-item batch with 409 RecordAlreadyExists so archive_group falls back
    // to single-item writes; let item 0 succeed and return 409 RecordAlreadyExists on item 1.
    failBatchApplyWritesAlreadyExists(1);

    let client = open(&alice, ALICE_DEVICE).await;
    let err = client
        .flush_labyrinth_queue()
        .await
        .expect_err("RecordAlreadyExists read-back must run and fail closed without Space read");
    drop(client);

    let writes = space_writes();
    // 0: MEK, 1: combined 2-item batch (409), 2: single item 0 (200), 3: single item 1 (409)
    assert_eq!(writes.len(), 4);
    let expected_rkey = writes[3]["writes"][0]["rkey"]
        .as_str()
        .expect("single write should carry rkey");
    let err_msg = catbird_mls_web::wasm_error::js_error_diagnostic(&err);
    assert!(
        err_msg.contains("RecordAlreadyExists read-back getRecord(")
            && err_msg.contains(expected_rkey),
        "expected verify_existing_space_batch_record error with parsed rkey `{expected_rkey}`, got: {err_msg}"
    );
    // Item 0 was flushed and dequeued; item 1 remains queued until read-back verification succeeds.
    assert_eq!(queued_rows(&alice), 1);
}

#[wasm_bindgen_test]
async fn labyrinth_recovery_presence_detects_remote_archive_and_methods() {
    let _fetch = install();
    let (alice, bob) = (did("presencetestalice"), did("presencetestbob"));
    let (alice_signer, _) = enroll(&alice, &bob).await;
    publish_did_document(&alice);

    let client = open(&alice, ALICE_DEVICE).await;

    // 1. Absent personal mailbox Space (404 SpaceNotFound from getDelegationToken,
    // authorizeSpaceSync, or listRecords) must resolve cleanly to archive_exists: false.
    for absent_stage in [
        Some("com.atproto.space.getDelegationToken"),
        Some("com.atproto.space.authorizeSpaceSync"),
        Some("com.atproto.space.listRecords"),
        None,
    ] {
        set_space_not_found_on(absent_stage);
        let absent_js = client
            .labyrinth_recovery_presence()
            .await
            .expect("absent presence query should succeed");
        let absent: catbird_mls_web::protocol::WasmLabyrinthRecoveryPresence =
            serde_wasm_bindgen::from_value(absent_js).expect("decode absent presence");
        assert!(!absent.local_state, "stage={absent_stage:?}");
        assert!(!absent.mailbox_epoch, "stage={absent_stage:?}");
        assert!(!absent.archive_exists, "stage={absent_stage:?}");
        assert!(!absent.requires_recovery, "stage={absent_stage:?}");
        assert!(!absent.has_recovery_code, "stage={absent_stage:?}");
        assert!(!absent.has_passkey_prf, "stage={absent_stage:?}");
        assert!(absent.recovery_methods.is_empty(), "stage={absent_stage:?}");
    }

    // 2. Publish remote directory head + virtual-device recovery methods.
    let _ = publish_epoch(&alice, &alice_signer, 1, true, true);
    let mailbox_space = catbird_mls::client::personal_mailbox_space_uri(&alice);
    publish_space_record(
        &mailbox_space,
        &alice,
        "blue.catbird.partridge.virtualDevice",
        "vd1",
        json!({ "mechanism": "code" }),
    );
    publish_space_record(
        &mailbox_space,
        &alice,
        "blue.catbird.partridge.virtualDevice",
        "vd2",
        json!({ "mechanism": "passkey" }),
    );

    let present_js = client
        .labyrinth_recovery_presence()
        .await
        .expect("present presence query should succeed");
    let present: catbird_mls_web::protocol::WasmLabyrinthRecoveryPresence =
        serde_wasm_bindgen::from_value(present_js).expect("decode present presence");
    assert!(!present.local_state);
    assert!(present.pds_head);
    assert!(present.ds_head);
    assert!(present.archive_exists);
    assert!(present.requires_recovery);
    assert!(present.has_recovery_code);
    assert!(present.has_passkey_prf);
    assert_eq!(present.recovery_methods, vec!["code", "passkey"]);

    // 3. Transient network error propagates so host enrollment can fail open cleanly.
    setFailHead(true);
    let err = client
        .labyrinth_recovery_presence()
        .await
        .expect_err("transient DS error must propagate");
    let err_msg = catbird_mls_web::wasm_error::js_error_diagnostic(&err);
    assert!(!err_msg.is_empty());
    setFailHead(false);
}

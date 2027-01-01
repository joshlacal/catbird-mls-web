//! Browser WASM integration tests for cache-first TTL, single-flight coalescing,
//! concurrent CARv1 verification, rev-floor rollback rejection, and batched OPFS writes.
#![cfg(target_arch = "wasm32")]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use catbird_mls::client::{chat_wire, deletion_authority};
use catbird_mls::storage::driver_wasm::{WasmAccountDb, WasmSqlBackend as _};
use catbird_mls_web::{SqliteConn, WasmMlsClient};
use openmls_basic_credential::SignatureKeyPair;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const SEQUENCER: &str = "did:web:ds.catbird.test";
const PDS_BASE: &str = "https://pds.catbird.test";
const DB_KEY_HEX: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

#[wasm_bindgen(inline_js = r#"
let originalFetch;
const originalNow = Date.now;
let handlerFn;
let counts = {};
let clockOffsetMs = 0;

export function installCacheTestFetch(fn) {
  originalFetch = globalThis.fetch;
  counts = {};
  clockOffsetMs = 0;
  handlerFn = fn;
  Date.now = () => originalNow() + clockOffsetMs;
  globalThis.fetch = async (request) => {
    const urlStr = typeof request === 'string' ? request : request.url;
    const url = new URL(urlStr);
    const key = url.hostname === 'plc.directory'
      ? 'plc.did_doc'
      : url.pathname.replace('/xrpc/', '');
    counts[key] = (counts[key] || 0) + 1;
    // Yield a macrotask/microtask tick so concurrent futures interleave realistically.
    await new Promise((r) => setTimeout(r, 5));
    const resJson = handlerFn(urlStr);
    const parsed = JSON.parse(resJson);
    const status = parsed.status || 200;
    const headers = parsed.contentType
      ? { 'content-type': parsed.contentType }
      : { 'content-type': 'application/json' };
    let body;
    if (parsed.bodyBase64) {
      const bin = atob(parsed.bodyBase64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      body = bytes;
    } else {
      body = typeof parsed.body === 'string' ? parsed.body : JSON.stringify(parsed.body);
    }
    const r = new Response(body, { status, headers });
    Object.defineProperty(r, 'url', { value: urlStr });
    return r;
  };
}

export function restoreCacheTestFetch() {
  if (originalFetch) globalThis.fetch = originalFetch;
  Date.now = originalNow;
  handlerFn = null;
}

export function resetCacheTestCounts() {
  counts = {};
}

export function getCacheTestCountsJson() {
  return JSON.stringify(counts);
}

export function advanceCacheTestClock(ms) {
  clockOffsetMs += ms;
}
"#)]
extern "C" {
    fn installCacheTestFetch(fn_cb: &js_sys::Function);
    fn restoreCacheTestFetch();
    fn resetCacheTestCounts();
    fn getCacheTestCountsJson() -> String;
    fn advanceCacheTestClock(ms: i32);
}

struct FetchGuard;
impl Drop for FetchGuard {
    fn drop(&mut self) {
        restoreCacheTestFetch();
    }
}

fn fetch_counts() -> BTreeMap<String, u64> {
    serde_json::from_str(&getCacheTestCountsJson()).unwrap()
}

fn pds_repo_key(did: &str, generation: u8) -> atproto_spaces::kem::P256SecretKey {
    let mut h = Sha256::new();
    h.update(b"cache-test-pds-key:");
    h.update(did.as_bytes());
    h.update([generation]);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&h.finalize());
    seed[0] = (seed[0] & 0x7f) | 1;
    atproto_spaces::kem::P256SecretKey::from_slice(&seed).unwrap()
}

fn pds_tid(seq: u64) -> String {
    const ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";
    let v = (1u64 << 62) | seq;
    (0..13)
        .rev()
        .map(|i| ALPHABET[((v >> (5 * i)) & 31) as usize] as char)
        .collect()
}

#[derive(Clone)]
struct MockRecord {
    rkey: String,
    value: Value,
    rev_override: Option<u64>,
}

#[derive(Default)]
struct MockPdsWorld {
    did_key_gen: BTreeMap<String, u8>,
    did_repo_rev: BTreeMap<String, u64>,
    /// `(did, collection)` -> records
    records: BTreeMap<(String, String), Vec<MockRecord>>,
}

impl MockPdsWorld {
    fn set_key_gen(&mut self, did: &str, gen: u8) {
        self.did_key_gen.insert(did.to_owned(), gen);
    }

    fn key_gen(&self, did: &str) -> u8 {
        self.did_key_gen.get(did).copied().unwrap_or(1)
    }

    fn set_repo_rev(&mut self, did: &str, rev_seq: u64) {
        self.did_repo_rev.insert(did.to_owned(), rev_seq);
    }

    fn put_record(&mut self, did: &str, collection: &str, rkey: &str, value: Value, rev_seq: u64) {
        let cur = self.did_repo_rev.entry(did.to_owned()).or_insert(rev_seq);
        if rev_seq > *cur {
            *cur = rev_seq;
        }
        let list = self
            .records
            .entry((did.to_owned(), collection.to_owned()))
            .or_default();
        list.retain(|r| r.rkey != rkey);
        list.push(MockRecord {
            rkey: rkey.to_owned(),
            value,
            rev_override: None,
        });
    }

    fn handle(&self, url_str: &str) -> String {
        use atproto_spaces::kem::encode_p256_did_key;
        use catbird_mls::labyrinth::repo_proof::{
            build_repo_proof_car_v1, encode_atproto_json_record_dagcbor,
        };
        use labyrinth::store::space::petrel_spaces::SigningKeyPair;

        let url = url::Url::parse(url_str).unwrap();
        if url.host_str() == Some("plc.directory") {
            let did = url.path().trim_start_matches('/');
            let gen = self.key_gen(did);
            let sign_mb = encode_p256_did_key(&pds_repo_key(did, gen).public_key());
            let doc = json!({
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#atproto"),
                    "controller": did,
                    "type": "Multikey",
                    "publicKeyMultibase": sign_mb.strip_prefix("did:key:").unwrap(),
                }],
                "service": [{
                    "id": format!("{did}#atproto_pds"),
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": PDS_BASE,
                }],
            });
            return json!({ "status": 200, "body": doc }).to_string();
        }
        let nsid = url.path().trim_start_matches("/xrpc/");
        let params: BTreeMap<String, String> = url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        match nsid {
            "com.atproto.repo.listRecords" => {
                let repo = params.get("repo").cloned().unwrap_or_default();
                let collection = params.get("collection").cloned().unwrap_or_default();
                let list = self
                    .records
                    .get(&(repo.clone(), collection.clone()))
                    .cloned()
                    .unwrap_or_default();
                let recs: Vec<Value> = list
                    .iter()
                    .map(|r| {
                        let (cid, _) = encode_atproto_json_record_dagcbor(&r.value).unwrap();
                        json!({
                            "uri": format!("at://{repo}/{collection}/{}", r.rkey),
                            "cid": cid.to_string(),
                            "value": r.value,
                        })
                    })
                    .collect();
                json!({ "status": 200, "body": { "records": recs } }).to_string()
            }
            "com.atproto.sync.getRecord" => {
                let did = params.get("did").cloned().unwrap_or_default();
                let collection = params.get("collection").cloned().unwrap_or_default();
                let rkey = params.get("rkey").cloned().unwrap_or_default();
                let Some(rec) = self
                    .records
                    .get(&(did.clone(), collection.clone()))
                    .and_then(|list| list.iter().find(|r| r.rkey == rkey))
                else {
                    return json!({ "status": 404, "body": { "error": "RecordNotFound" } })
                        .to_string();
                };
                let (_, dagcbor) = encode_atproto_json_record_dagcbor(&rec.value).unwrap();
                let sk = SigningKeyPair::from_p256_bytes(
                    &pds_repo_key(&did, self.key_gen(&did)).to_bytes(),
                )
                .unwrap();
                let rev_seq = rec
                    .rev_override
                    .unwrap_or_else(|| self.did_repo_rev.get(&did).copied().unwrap_or(1));
                let rev = pds_tid(rev_seq);
                let (_, car) = build_repo_proof_car_v1(
                    &did,
                    &rev,
                    &[(format!("{collection}/{rkey}"), dagcbor)],
                    &sk,
                )
                .unwrap();
                json!({
                    "status": 200,
                    "contentType": "application/vnd.ipld.car",
                    "bodyBase64": STANDARD.encode(car),
                })
                .to_string()
            }
            other => panic!("unexpected mock URL nsid: {other} ({url_str})"),
        }
    }
}

fn install_world(world: Rc<RefCell<MockPdsWorld>>) -> FetchGuard {
    let cb =
        Closure::<dyn Fn(String) -> String>::new(move |url: String| world.borrow().handle(&url));
    installCacheTestFetch(cb.as_ref().unchecked_ref());
    cb.forget();
    FetchGuard
}

fn make_device_record(did: &str, device_id: &str, signer: &SignatureKeyPair) -> Value {
    let body_bytes =
        chat_wire::build_pds_device_put_record_body(did, device_id, signer.public()).unwrap();
    let body: Value = serde_json::from_slice(&body_bytes).unwrap();
    body["record"].clone()
}

fn make_revocation_record(
    did: &str,
    actor_device_id: &str,
    target_device_id: &str,
    created_at: &str,
    signer: &SignatureKeyPair,
    reason: Option<&str>,
) -> (String, Value) {
    let body_bytes = chat_wire::build_pds_device_revocation_create_record_body_at(
        did,
        actor_device_id,
        target_device_id,
        created_at,
        signer,
        reason,
    )
    .unwrap();
    let body: Value = serde_json::from_slice(&body_bytes).unwrap();
    (
        body["rkey"].as_str().unwrap_or(target_device_id).to_owned(),
        body["record"].clone(),
    )
}

fn test_plc_did(tag: &str) -> String {
    let mut suffix: String = tag
        .chars()
        .filter(|c| matches!(c, 'a'..='z' | '2'..='7'))
        .take(24)
        .collect();
    while suffix.len() < 24 {
        suffix.push('a');
    }
    format!("did:plc:{suffix}")
}

async fn open_test_client(tag: &str) -> (WasmMlsClient, String) {
    let did = test_plc_did(&format!("caller{tag}"));
    let db_path = format!("catbird-mls/cache-test-{tag}.db");
    let client = WasmMlsClient::open_with_db_path_async(
        did,
        "11111111-1111-4111-8111-111111111111".into(),
        SEQUENCER.into(),
        "https://ds.catbird.test".into(),
        PDS_BASE.into(),
        DB_KEY_HEX.into(),
        &db_path,
    )
    .await
    .unwrap();
    client.set_auth_token(Some("test-session".into()));
    (client, db_path)
}

#[wasm_bindgen_test]
async fn resolve_did_document_cache_first_ttl_expiry_and_force_refresh() {
    let world = Rc::new(RefCell::new(MockPdsWorld::default()));
    let _guard = install_world(Rc::clone(&world));
    let (mut client, db_path) = open_test_client("diddoc2").await;
    let peer = test_plc_did("peerdoc2");
    let peer = peer.as_str();

    // Cold fetch -> 1 HTTP GET.
    let doc1 = client
        .test_resolve_did_document(peer, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetch_counts().get("plc.did_doc").copied().unwrap_or(0), 1);

    // Warm read within 5-minute TTL -> 0 additional HTTP GETs.
    let doc2 = client
        .test_resolve_did_document(peer, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(doc1, doc2);
    assert_eq!(fetch_counts().get("plc.did_doc").copied().unwrap_or(0), 1);

    // Advance past 5-minute fresh-read TTL -> triggers live refresh.
    advanceCacheTestClock(5 * 60 * 1000 + 1);
    let _doc3 = client
        .test_resolve_did_document(peer, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetch_counts().get("plc.did_doc").copied().unwrap_or(0), 2);

    // Rotate #atproto key and call force_refresh within TTL -> fetches new key and records rotation.
    world.borrow_mut().set_key_gen(peer, 2);
    let doc4 = client
        .test_resolve_did_document(peer, true)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(doc1, doc4);
    assert_eq!(fetch_counts().get("plc.did_doc").copied().unwrap_or(0), 3);

    client.close();
    let db = WasmAccountDb::new(Rc::new(SqliteConn::open(&db_path, DB_KEY_HEX).unwrap()));
    assert_eq!(
        db.backend()
            .get_account_meta(&format!("did_identity_changed:{peer}"))
            .unwrap()
            .as_deref(),
        Some("1")
    );
}

#[wasm_bindgen_test]
async fn resolve_peer_home_ds_did_cache_first_ttl_and_rev_floor_rollback() {
    let world = Rc::new(RefCell::new(MockPdsWorld::default()));
    let peer = test_plc_did("peerdecl2");
    let peer = peer.as_str();
    world.borrow_mut().put_record(
        peer,
        "blue.catbird.chat.declaration",
        "self",
        json!({
            "$type": "blue.catbird.chat.declaration",
            "allowIncoming": "all",
            "protocolVersion": "1",
            "createdAt": "2026-12-01T00:00:00.000Z",
            "deliveryService": SEQUENCER,
        }),
        10,
    );
    let _guard = install_world(Rc::clone(&world));
    let (mut client, db_path) = open_test_client("decl1").await;

    // Cold fetch -> 1 DID doc + 1 sync.getRecord.
    let ds1 = client
        .test_resolve_peer_home_ds_did(peer, false)
        .await
        .unwrap();
    assert_eq!(ds1.as_deref(), Some(SEQUENCER));
    assert_eq!(
        fetch_counts()
            .get("com.atproto.sync.getRecord")
            .copied()
            .unwrap_or(0),
        1
    );

    // Warm read within 5-minute TTL -> 0 extra HTTP calls.
    let ds2 = client
        .test_resolve_peer_home_ds_did(peer, false)
        .await
        .unwrap();
    assert_eq!(ds2.as_deref(), Some(SEQUENCER));
    assert_eq!(
        fetch_counts()
            .get("com.atproto.sync.getRecord")
            .copied()
            .unwrap_or(0),
        1
    );

    // Advance past 5-minute TTL -> live refresh.
    advanceCacheTestClock(5 * 60 * 1000 + 1);
    let ds3 = client
        .test_resolve_peer_home_ds_did(peer, false)
        .await
        .unwrap();
    assert_eq!(ds3.as_deref(), Some(SEQUENCER));
    assert_eq!(
        fetch_counts()
            .get("com.atproto.sync.getRecord")
            .copied()
            .unwrap_or(0),
        2
    );

    // Pin a higher rev floor and serve a rolled-back declaration -> must reject rollback.
    client.close();
    {
        let db = WasmAccountDb::new(Rc::new(SqliteConn::open(&db_path, DB_KEY_HEX).unwrap()));
        db.write_tx(|tx| {
            tx.put_account_meta(&format!("pds_repo_rev_floor:{peer}"), &pds_tid(50), 1)
        })
        .unwrap();
    }
    let (client, _) = open_test_client("decl1").await;
    let err = client
        .test_resolve_peer_home_ds_did(peer, false)
        .await
        .expect_err("rolled-back declaration must fail closed");
    assert!(
        err.to_lowercase().contains("rollback"),
        "expected rev-floor rollback error, got: {err}"
    );
}

#[wasm_bindgen_test]
async fn single_flight_coalescing_negative_miss_and_ttl_expiry() {
    let world = Rc::new(RefCell::new(MockPdsWorld::default()));
    let peer = test_plc_did("peersf2");
    let peer = peer.as_str();
    let dev1 = "22222222-2222-4222-8222-222222222221";
    let dev2 = "22222222-2222-4222-8222-222222222222";
    let signer1 =
        SignatureKeyPair::new(catbird_mls_web::CIPHERSUITE.signature_algorithm()).unwrap();
    let signer2 =
        SignatureKeyPair::new(catbird_mls_web::CIPHERSUITE.signature_algorithm()).unwrap();
    world.borrow_mut().put_record(
        peer,
        "blue.catbird.chat.device",
        dev1,
        make_device_record(peer, dev1, &signer1),
        10,
    );
    let _guard = install_world(Rc::clone(&world));
    let (client, _db_path) = open_test_client("sf1").await;

    // 4 concurrent fresh verifications for the same DID must coalesce into 1 live PDS sequence.
    let results = futures_util::future::join_all(
        (0..4).map(|_| client.test_verify_peer_device_keys_via_pds(peer)),
    )
    .await;
    for res in results {
        let pairs = res.unwrap();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, dev1);
    }
    let counts = fetch_counts();
    assert_eq!(
        counts.get("com.atproto.repo.listRecords").copied().unwrap_or(0),
        2,
        "expected exactly 1 device + 1 deviceRevocation listRecords across 4 concurrent callers: {counts:?}"
    );
    assert_eq!(
        counts.get("plc.did_doc").copied().unwrap_or(0),
        1,
        "expected exactly 1 DID doc fetch: {counts:?}"
    );

    // Warm cached pds_device_key hit for dev1 -> 0 extra HTTP calls.
    resetCacheTestCounts();
    let k1 = client.test_pds_device_key_cached(peer, dev1).await.unwrap();
    assert_eq!(k1, signer1.public());
    assert!(
        fetch_counts().is_empty(),
        "expected 0 HTTP calls on warm cached hit"
    );

    // Negative miss: dev2 is enrolled on PDS while dev1 is cached -> evicts and fetches once.
    world.borrow_mut().put_record(
        peer,
        "blue.catbird.chat.device",
        dev2,
        make_device_record(peer, dev2, &signer2),
        12,
    );
    let k2 = client.test_pds_device_key_cached(peer, dev2).await.unwrap();
    assert_eq!(k2, signer2.public());
    assert_eq!(
        fetch_counts()
            .get("com.atproto.repo.listRecords")
            .copied()
            .unwrap_or(0),
        2
    );

    // Advance past 60s PDS_DEVICE_KEY_CACHE_TTL_MS -> cached read triggers live refresh.
    resetCacheTestCounts();
    advanceCacheTestClock(60_001);
    let pairs = client
        .test_verify_peer_device_keys_cached(peer)
        .await
        .unwrap();
    assert_eq!(pairs.len(), 2);
    assert_eq!(
        fetch_counts()
            .get("com.atproto.repo.listRecords")
            .copied()
            .unwrap_or(0),
        2
    );
}

#[wasm_bindgen_test]
async fn revocation_after_cached_read_is_observed_by_fresh_membership_and_recovery_checks() {
    let world = Rc::new(RefCell::new(MockPdsWorld::default()));
    let peer1 = test_plc_did("peerrevf1");
    let peer2 = test_plc_did("peerrevf2");
    let peer3 = test_plc_did("peerrevf3");
    let dev_a = "55555555-5555-4555-8555-555555555501";
    let dev_b = "55555555-5555-4555-8555-555555555502";

    let mut signers = BTreeMap::new();
    for peer in [&peer1, &peer2, &peer3] {
        let sa = SignatureKeyPair::new(catbird_mls_web::CIPHERSUITE.signature_algorithm()).unwrap();
        let sb = SignatureKeyPair::new(catbird_mls_web::CIPHERSUITE.signature_algorithm()).unwrap();
        {
            let mut w = world.borrow_mut();
            w.put_record(
                peer,
                "blue.catbird.chat.device",
                dev_a,
                make_device_record(peer, dev_a, &sa),
                10,
            );
            w.put_record(
                peer,
                "blue.catbird.chat.device",
                dev_b,
                make_device_record(peer, dev_b, &sb),
                11,
            );
        }
        signers.insert(peer.clone(), (sa, sb));
    }

    let _guard = install_world(Rc::clone(&world));
    let (client, _db_path) = open_test_client("revfresh1").await;

    // 1. Warm the device-key cache via ordinary cached reads for all three peers.
    for peer in [&peer1, &peer2, &peer3] {
        let cached = client
            .test_verify_peer_device_keys_cached(peer)
            .await
            .unwrap();
        assert_eq!(cached.len(), 2);
    }
    resetCacheTestCounts();
    assert_eq!(
        client
            .test_verify_peer_device_keys_cached(&peer1)
            .await
            .unwrap()
            .len(),
        2
    );
    assert!(
        fetch_counts().is_empty(),
        "expected warm cached read to hit pds_device_key_cache without HTTP"
    );

    // 2. Revoke dev_b on all three peers' PDSes WITHOUT advancing the clock (still within 60s TTL).
    for peer in [&peer1, &peer2, &peer3] {
        let (sa, _) = &signers[peer];
        let (rev_rkey, rev_rec) =
            make_revocation_record(peer, dev_a, dev_b, "2026-12-05T00:00:00.000Z", sa, None);
        world.borrow_mut().put_record(
            peer,
            "blue.catbird.chat.deviceRevocation",
            &rev_rkey,
            rev_rec,
            20,
        );
    }

    // 3a. Fresh single-peer check (`verify_peer_device_keys_via_pds`) observes revocation immediately.
    resetCacheTestCounts();
    let fresh1 = client
        .test_verify_peer_device_keys_via_pds(&peer1)
        .await
        .unwrap();
    assert_eq!(fresh1.len(), 1);
    assert_eq!(fresh1[0].0, dev_a);
    assert_eq!(
        fetch_counts()
            .get("com.atproto.repo.listRecords")
            .copied()
            .unwrap_or(0),
        2
    );

    // 3b. Fresh batch check (`verify_peer_device_keys_batch`, used by create_group / add_group_members /
    //     join_recovery_welcome / prepare_c33_publication) observes revocation immediately.
    resetCacheTestCounts();
    let fresh_batch = client
        .test_verify_peer_device_keys_batch(vec![peer2.clone()])
        .await
        .unwrap();
    assert_eq!(fresh_batch[&peer2].len(), 1);
    assert_eq!(fresh_batch[&peer2][0].0, dev_a);
    assert_eq!(
        fetch_counts()
            .get("com.atproto.repo.listRecords")
            .copied()
            .unwrap_or(0),
        2
    );

    // 3c. Fresh per-device check (`pds_device_key`, used by leaf recovery & control entries)
    //     rejects the revoked device immediately even though it was previously cached.
    resetCacheTestCounts();
    let err = client
        .test_pds_device_key(&peer3, dev_b)
        .await
        .expect_err("revoked device must fail closed on fresh pds_device_key check");
    assert!(
        err.contains("not a PDS-authorized device"),
        "unexpected error: {err}"
    );
    assert_eq!(
        fetch_counts()
            .get("com.atproto.repo.listRecords")
            .copied()
            .unwrap_or(0),
        2
    );
}

#[wasm_bindgen_test]
async fn batched_revocation_persistence_and_rev_floor_rollback_rejection() {
    let world = Rc::new(RefCell::new(MockPdsWorld::default()));
    let peer = test_plc_did("peerrev2");
    let peer = peer.as_str();
    let dev_active = "33333333-3333-4333-8333-333333333331";
    let dev_rev1 = "33333333-3333-4333-8333-333333333332";
    let dev_rev2 = "33333333-3333-4333-8333-333333333333";
    let s_active =
        SignatureKeyPair::new(catbird_mls_web::CIPHERSUITE.signature_algorithm()).unwrap();
    let s_rev1 = SignatureKeyPair::new(catbird_mls_web::CIPHERSUITE.signature_algorithm()).unwrap();
    let s_rev2 = SignatureKeyPair::new(catbird_mls_web::CIPHERSUITE.signature_algorithm()).unwrap();
    {
        let mut w = world.borrow_mut();
        w.put_record(
            peer,
            "blue.catbird.chat.device",
            dev_active,
            make_device_record(peer, dev_active, &s_active),
            10,
        );
        w.put_record(
            peer,
            "blue.catbird.chat.device",
            dev_rev1,
            make_device_record(peer, dev_rev1, &s_rev1),
            11,
        );
        w.put_record(
            peer,
            "blue.catbird.chat.device",
            dev_rev2,
            make_device_record(peer, dev_rev2, &s_rev2),
            12,
        );
        let (rev_rkey1, rev_rec1) = make_revocation_record(
            peer,
            dev_active,
            dev_rev1,
            "2026-12-01T00:00:00.000Z",
            &s_active,
            None,
        );
        w.put_record(
            peer,
            "blue.catbird.chat.deviceRevocation",
            &rev_rkey1,
            rev_rec1,
            20,
        );
        let self_op = "0123456789abcdef0123456789abcdef";
        let reason = format!(
            "{}{self_op}",
            deletion_authority::DELETE_ACCOUNT_DATA_REVOCATION_REASON_PREFIX
        );
        let (rev_rkey2, rev_rec2) = make_revocation_record(
            peer,
            dev_rev2,
            dev_rev2,
            "2026-12-02T00:00:00.000Z",
            &s_rev2,
            Some(&reason),
        );
        w.put_record(
            peer,
            "blue.catbird.chat.deviceRevocation",
            &rev_rkey2,
            rev_rec2,
            25,
        );
    }
    let _guard = install_world(Rc::clone(&world));
    let (mut client, db_path) = open_test_client("rev1").await;

    let pairs = client
        .test_verify_peer_device_keys_via_pds(peer)
        .await
        .unwrap();
    assert_eq!(pairs.len(), 1);
    assert_eq!(pairs[0].0, dev_active);

    // Verify all revocations, highest commit_rev floor (25), and authorized_device_keys persisted.
    client.close();
    {
        let db = WasmAccountDb::new(Rc::new(SqliteConn::open(&db_path, DB_KEY_HEX).unwrap()));
        assert_eq!(
            db.backend()
                .get_account_meta(&format!("pds_repo_rev_floor:{peer}"))
                .unwrap()
                .as_deref(),
            Some(pds_tid(25).as_str())
        );
        assert!(db
            .backend()
            .get_account_meta(&deletion_authority::verified_device_revocation_key(
                peer, dev_rev1
            ))
            .unwrap()
            .is_some());
        assert!(db
            .backend()
            .get_account_meta(&deletion_authority::verified_device_revocation_key(
                peer, dev_rev2
            ))
            .unwrap()
            .is_some());
        assert_eq!(
            db.backend()
                .get_account_meta(&deletion_authority::verified_device_revocation_self_op_key(
                    peer, dev_rev2
                ))
                .unwrap()
                .as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert!(db
            .backend()
            .get_account_meta(&format!("authorized_device_keys:{peer}"))
            .unwrap()
            .is_some());
    }

    // Roll back repo rev on mock PDS to 10 (< floor 25) and re-verify -> must reject rollback!
    world.borrow_mut().set_repo_rev(peer, 10);
    let (client, _) = open_test_client("rev1").await;
    let err = client
        .test_verify_peer_device_keys_via_pds(peer)
        .await
        .expect_err("device record below pds_repo_rev_floor must fail closed");
    assert!(
        err.to_lowercase().contains("rollback"),
        "expected rev-floor rollback error, got: {err}"
    );
}

#[wasm_bindgen_test]
async fn bounded_concurrent_peer_batch_matches_sequential_results() {
    let world = Rc::new(RefCell::new(MockPdsWorld::default()));
    let mut dids = Vec::new();
    for i in 2..8u8 {
        let did = test_plc_did(&format!("batchpeer{i}"));
        let dev = format!("44444444-4444-4444-8444-44444444440{i}");
        let signer =
            SignatureKeyPair::new(catbird_mls_web::CIPHERSUITE.signature_algorithm()).unwrap();
        world.borrow_mut().put_record(
            &did,
            "blue.catbird.chat.device",
            &dev,
            make_device_record(&did, &dev, &signer),
            10 + u64::from(i),
        );
        dids.push(did);
    }
    let _guard = install_world(Rc::clone(&world));
    let (client, _db_path) = open_test_client("batch1").await;

    let verified = client
        .test_verify_peer_device_keys_batch(dids.clone())
        .await
        .unwrap();
    assert_eq!(verified.len(), 6);
    for did in &dids {
        assert_eq!(verified[did].len(), 1);
    }

    // Second cached batch call hits cache -> 0 extra HTTP requests.
    resetCacheTestCounts();
    let verified_cached = client
        .test_verify_peer_device_keys_batch_cached(dids.clone())
        .await
        .unwrap();
    assert_eq!(verified, verified_cached);
    assert!(fetch_counts().is_empty());

    // Second fresh batch call ALWAYS queries PDS live (2 listRecords per peer = 12).
    resetCacheTestCounts();
    let verified_fresh = client
        .test_verify_peer_device_keys_batch(dids.clone())
        .await
        .unwrap();
    assert_eq!(verified, verified_fresh);
    assert_eq!(
        fetch_counts()
            .get("com.atproto.repo.listRecords")
            .copied()
            .unwrap_or(0),
        12
    );

    // Batch with an unenrolled peer fails closed.
    let mut with_missing = dids;
    with_missing.push(test_plc_did("missingpeer"));
    let err = client
        .test_verify_peer_device_keys_batch(with_missing)
        .await
        .expect_err("batch with unenrolled peer must fail closed");
    assert!(
        err.contains("zero valid blue.catbird.chat.device records"),
        "unexpected error: {err}"
    );
}

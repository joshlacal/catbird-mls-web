//! Repeatable browser OPFS + OpenMLS X-Wing hot-path latency benchmark for `WasmMlsClient`.
//! Runs inside a real Dedicated Worker (`wasm_bindgen_test`) backed by encrypted SQLite over OPFS.
#![cfg(target_arch = "wasm32")]

use std::rc::Rc;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use catbird_mls::chat_v2::transcript::{
    decode_strict_json, project_signed_body, SignedMutationKind, SigningTranscript,
};
use catbird_mls::client::{chat_wire, REQUIRED_LABYRINTH_OAUTH_SCOPES};
use catbird_mls::metadata::derive_metadata_key_from_group;
use catbird_mls::storage::driver_wasm::{WasmAccountDb, WasmSqlBackend as _};
use catbird_mls::storage::ConversationRow;
use catbird_mls_web::{SqliteConn, WasmMlsClient};
use labyrinth_protocol::receipt::{sign_sequencer_receipt, SequencerReceiptPayload};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const SEQUENCER: &str = "did:web:ds.catbird.test";
const CIPHERSUITE: Ciphersuite = catbird_mls_web::CIPHERSUITE;
const ALICE_DEVICE: &str = "11111111-1111-4111-8111-111111111111";
const BOB_DEVICE: &str = "22222222-2222-4222-8222-222222222222";

#[wasm_bindgen(inline_js = r#"
let originalFetch;
const originalNow = Date.now;
let receiptFor;
let pdsRepo;
let ds;

const bytes = (v) => (typeof v === 'string' ? v : v.$bytes);
const compare = (a, b) => {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  return 0;
};

function sequence(text) {
  const parsed = JSON.parse(text);
  const signedRequest = parsed.signedRequest;
  const b = signedRequest.body;
  const cid = b.prior.conversationId;
  const done = ds.accepted[`${cid} ${b.messageId}`];
  if (done) {
    return done.text === text ? [200, done.response] : [409, {error: 'InvalidRequest', message: 'messageId conflict'}];
  }
  const device = `${cid} ${b.actorDid} ${b.actorDeviceId}`;
  const position = [b.prior.generation, b.prior.epoch, b.sendCounter];
  const last = ds.order[device];
  if (last && compare(position, last) <= 0) {
    return [400, {error: 'StaleSend', message: 'StaleSend'}];
  }
  ds.order[device] = position;
  const seq = ++ds.seq[cid];
  const entry = {
    $type: 'blue.catbird.chat.defs#applicationEntry',
    entryId: b.messageId,
    conversationId: cid,
    seq,
    signedRequest,
    sequencerReceipt: JSON.parse(receiptFor(JSON.stringify({body: b, seq, keyGeneration: 1}))),
    receivedAt: new Date().toISOString()
  };
  ds.entries[cid].push(entry);
  const response = {entry};
  if (!ds.strictLegacy && parsed.acknowledge && typeof parsed.acknowledge.upToSeq === 'number') {
    const ack = parsed.acknowledge;
    ds.acked[`${ack.conversationId} ${ack.actorDeviceId}`] = ack.upToSeq;
    response.acknowledgedSeq = ack.upToSeq;
    response.prunedCount = 1;
  }
  ds.accepted[`${cid} ${b.messageId}`] = {text, response};
  return [200, response];
}

export function installPerfDs(receipt, repoOp, didDoc) {
  originalFetch = globalThis.fetch;
  Date.now = originalNow;
  receiptFor = receipt;
  pdsRepo = repoOp;
  ds = {
    records: {}, accepted: {}, order: {}, seq: {}, entries: {},
    kps: {}, coords: {}, recoveries: {}, acked: {},
    counts: {}, jtiSeq: 0, usedJtis: new Set(), omitInlineState: false, entriesPageLimit: 0
  };
  const bump = (k) => { ds.counts[k] = (ds.counts[k] || 0) + 1; };
  globalThis.fetch = async (request) => {
    const reply = (body, status = 200) => {
      const r = new Response(JSON.stringify(body), {status, headers: {'content-type': 'application/json'}});
      Object.defineProperty(r, 'url', {value: request.url});
      return r;
    };
    const url = new URL(request.url);
    if (url.hostname === 'plc.directory') {
      bump('plc.did_doc');
      const did = decodeURIComponent(url.pathname.slice(1));
      return reply(JSON.parse(pdsRepo('doc', did, 'https://pds.catbird.test', '', '')));
    }
    if (url.pathname === '/.well-known/did.json') {
      bump('web.did_doc');
      return reply(JSON.parse(didDoc));
    }
    const nsid = url.pathname.replace('/xrpc/', '');
    bump(nsid);
    if (nsid.startsWith('blue.catbird.chat.')) {
      const authHeader = request.headers.get('authorization') || '';
      if (authHeader.startsWith('Bearer service-auth-')) {
        if (ds.usedJtis.has(authHeader)) {
          return reply({error: 'InvalidToken', message: 'ENFORCE_JTI replay rejected'}, 401);
        }
        ds.usedJtis.add(authHeader);
      }
    }
    const text = request.method === 'POST' ? await request.clone().text() : '';
    const b = text ? JSON.parse(text).signedRequest?.body : undefined;
    switch (nsid) {
      case 'com.atproto.server.getServiceAuth': {
        const aud = url.searchParams.get('aud') || '';
        if (!aud.endsWith('#atproto_mls')) {
          return reply({error: 'InvalidAudience', message: `expected #atproto_mls, got ${aud}`}, 400);
        }
        const lxm = url.searchParams.get('lxm') || 'unknown';
        bump(`getServiceAuth:${lxm}`);
        ds.jtiSeq += 1;
        return reply({token: `service-auth-${ds.jtiSeq}`});
      }
      case 'com.atproto.repo.createRecord':
      case 'com.atproto.repo.putRecord': {
        const r = JSON.parse(text);
        const uri = `at://${r.repo}/${r.collection}/${r.rkey}`;
        ds.records[uri] = r.record;
        return reply({uri, cid: pdsRepo('cid', JSON.stringify(r.record), '', '', '')});
      }
      case 'com.atproto.repo.getRecord': {
        const uri = `at://${url.searchParams.get('repo')}/${url.searchParams.get('collection')}/${url.searchParams.get('rkey')}`;
        return uri in ds.records
          ? reply({uri, cid: pdsRepo('cid', JSON.stringify(ds.records[uri]), '', '', ''), value: ds.records[uri]})
          : reply({error: 'RecordNotFound', message: uri}, 400);
      }
      case 'com.atproto.repo.listRecords': {
        const prefix = `at://${url.searchParams.get('repo')}/${url.searchParams.get('collection')}/`;
        return reply({records: Object.entries(ds.records).filter(([uri]) => uri.startsWith(prefix))
          .map(([uri, value]) => ({uri, cid: pdsRepo('cid', JSON.stringify(value), '', '', ''), value}))});
      }
      case 'com.atproto.sync.getRecord': {
        const did = url.searchParams.get('did'), col = url.searchParams.get('collection'), rkey = url.searchParams.get('rkey');
        const uri = `at://${did}/${col}/${rkey}`;
        if (!(uri in ds.records)) return reply({error: 'RecordNotFound'}, 404);
        const b64 = pdsRepo('car', did, col, rkey, JSON.stringify(ds.records[uri]));
        const car = Uint8Array.from(atob(b64), (ch) => ch.charCodeAt(0));
        const rc = new Response(car, {status: 200, headers: {'content-type': 'application/vnd.ipld.car'}});
        Object.defineProperty(rc, 'url', {value: request.url});
        return rc;
      }
      case 'blue.catbird.chat.enrollDevice':
        ds.kps[b.deviceId] = b.keyPackages.slice();
        return reply({device: {deviceId: b.deviceId, keyId: b.keyId, signaturePublicKey: b.signaturePublicKey,
          authGeneration: 1, status: 'active', availablePackageCount: 2, reservedPackageCount: 0,
          createdAt: '2026-11-07T00:00:00.000Z', updatedAt: '2026-11-07T00:00:00.000Z'}});
      case 'blue.catbird.chat.publishDirectRequestKeys': return reply({revision: b.revision, enabled: true});
      case 'blue.catbird.chat.replenishKeyPackages': return reply({acceptedCount: b.keyPackages.length});
      case 'blue.catbird.chat.sendMessage': {
        const [status, body] = sequence(text);
        return reply(body, status);
      }
      case 'blue.catbird.chat.getEntries': {
        if (ds.strictLegacy && (url.searchParams.has('includeState') || url.searchParams.has('deletionsAfter'))) {
          return reply({error: 'InvalidRequest', message: 'InvalidRequest'}, 400);
        }
        const after = Number(url.searchParams.get('afterSeq'));
        const cid = url.searchParams.get('conversationId');
        const remaining = (ds.entries[cid] || []).filter((e) => e.seq > after);
        const limited = ds.entriesPageLimit > 0 ? remaining.slice(0, ds.entriesPageLimit) : remaining;
        const body = {entries: limited, hasMore: limited.length < remaining.length};
        if (url.searchParams.has('deletionsAfter')) {
          bump('getEntries.deletionsAfter');
        }
        if (url.searchParams.get('includeState') === 'true') {
          bump('getEntries.includeState');
        }
        if (!ds.omitInlineState && url.searchParams.get('includeState') === 'true') {
          if (url.searchParams.get('deletionsAfter') === null) {
            return reply({error: 'InvalidRequest', message: 'PaginationRequired: deletionsAfter required with includeState'}, 400);
          }
          body.conversationState = {
            state: {conversationId: cid, kind: 'group', coordinates: ds.coords[cid], participants: []},
            pendingResetRequests: [],
            pendingLeaveRequests: [],
            accountDeletions: [],
            pendingLeafRecoveryRequests: []
          };
        }
        return reply(body);
      }
      case 'blue.catbird.chat.acknowledgeEntries': {
        const a = JSON.parse(text);
        ds.acked[`${a.conversationId} ${a.actorDeviceId}`] = a.upToSeq;
        return reply({acknowledgedSeq: a.upToSeq, prunedCount: 0});
      }
      case 'blue.catbird.chat.getConversations': {
        if (ds.inventoryFault) {
          const {code, status, retry} = ds.inventoryFault;
          const response = reply({error: code, message: code}, status);
          if (retry) response.headers.set('Retry-After', retry);
          return response;
        }
        return reply({items: [], hasMore: false});
      }
      case 'blue.catbird.chat.getPendingWelcomes':
        return reply({items: [], hasMore: false});
      case 'blue.catbird.chat.getConversationState': {
        if (ds.strictLegacy && !url.searchParams.has('deletionsAfter')) {
          return reply({error: 'ProtocolUpgradeRequired'}, 400);
        }
        const cid = url.searchParams.get('conversationId');
        return reply({
          state: {conversationId: cid, kind: 'group', coordinates: ds.coords[cid], participants: []},
          pendingLeafRecoveryRequests: [],
          pendingLeaveRequests: [],
          accountDeletions: []
        });
      }
      default: return reply({error: 'NotFound', message: nsid}, 404);
    }
  };
}

export function restorePerfDs() {
  if (originalFetch) globalThis.fetch = originalFetch;
  Date.now = originalNow;
}

export function openPerfConvo(cid, coordsJson) {
  ds.seq[cid] = 1;
  ds.entries[cid] = [];
  ds.coords[cid] = JSON.parse(coordsJson);
}

export function resetPerfCounts() {
  ds.counts = {};
}

export function getPerfCountsJson() {
  return JSON.stringify(ds.counts);
}

export function getLatestEntryJson(cid) {
  const arr = ds.entries[cid] || [];
  return JSON.stringify(arr[arr.length - 1] || null);
}

export function getAckedSeq(cid, devId) {
  return ds.acked[`${cid} ${devId}`] || 0;
}

export function setInventoryFault(code, status, retry) {
  ds.inventoryFault = code ? {code, status, retry} : null;
}
export function advancePerfClock(ms) {
  Date.now = () => originalNow() + ms;
}
export function setStrictLegacy(flag) { ds.strictLegacy = flag; }

export function setOmitInlineState(flag) {
  ds.omitInlineState = Boolean(flag);
}

export function setEntriesPageLimit(limit) {
  ds.entriesPageLimit = Number(limit) || 0;
}

export function perfNowMs() {
  return globalThis.performance.now();
}

export function plainRoundtrip(v) {
  return v === undefined || v === null ? v : JSON.parse(JSON.stringify(v, (_k, val) => {
    if (typeof val === 'bigint') return Number(val);
    if (val instanceof Uint8Array) return Array.from(val);
    return val;
  }));
}
"#)]
extern "C" {
    fn installPerfDs(receipt: &js_sys::Function, repo_op: &js_sys::Function, did_doc: &str);
    fn restorePerfDs();
    fn openPerfConvo(cid: &str, coords_json: &str);
    fn resetPerfCounts();
    fn getPerfCountsJson() -> String;
    fn getLatestEntryJson(cid: &str) -> String;
    fn getAckedSeq(cid: &str, dev_id: &str) -> i32;
    fn setOmitInlineState(flag: bool);
    fn setEntriesPageLimit(limit: u32);
    fn setStrictLegacy(flag: bool);
    fn setInventoryFault(code: &str, status: u16, retry: &str);
    fn advancePerfClock(ms: i32);
    fn perfNowMs() -> f64;
    fn plainRoundtrip(v: JsValue) -> JsValue;
}

struct RestoreGuard;
impl Drop for RestoreGuard {
    fn drop(&mut self) {
        restorePerfDs();
    }
}

fn sequencer_key(generation: u64) -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&[18 + generation as u8; 32]).unwrap()
}

fn receipt_kid_for(sequencer_did: &str, generation: u64) -> String {
    format!("{sequencer_did}#mls-receipt-{generation}")
}

fn receipt_for(request: String) -> String {
    let request: Value = serde_json::from_str(&request).unwrap();
    let sequencer_did = request["sequencerDid"].as_str().unwrap_or(SEQUENCER);
    let body = &request["body"];
    let generation = request["keyGeneration"].as_u64().unwrap();
    let control = request["control"].as_bool().unwrap_or(false);
    let coordinate = if control {
        body.get("next")
            .or_else(|| body.get("successor"))
            .or_else(|| body.get("retired"))
            .or_else(|| body.get("prior"))
            .unwrap()
    } else {
        &body["prior"]
    };
    let text = |v: &Value| v.as_str().unwrap().to_owned();
    let (entry_id, archive_commitment) = if control {
        let kind = body["$type"]
            .as_str()
            .and_then(SignedMutationKind::from_type_id)
            .unwrap();
        let strict = decode_strict_json(&serde_json::to_vec(body).unwrap()).unwrap();
        let projected = project_signed_body(kind, &strict).unwrap();
        let transcript = SigningTranscript::build_for(kind, &projected).unwrap();
        (text(&request["entryId"]), *transcript.request_digest())
    } else {
        (
            text(&body["messageId"]),
            chat_wire::json_bytes(&body["aad"]["archiveCommitment"])
                .unwrap()
                .try_into()
                .unwrap(),
        )
    };
    let payload = SequencerReceiptPayload {
        sequencer_did: sequencer_did.into(),
        conversation_id: text(&coordinate["conversationId"]),
        group_id: chat_wire::json_bytes(&coordinate["groupId"]).unwrap(),
        epoch: coordinate["epoch"].as_u64().unwrap(),
        sender_device_did_url: format!(
            "{}#{}",
            text(&body["actorDid"]),
            text(&body["actorDeviceId"])
        ),
        entry_id,
        archive_commitment,
        seq: request["seq"].as_u64().unwrap(),
        issued_at_ms: js_sys::Date::now() as i64,
    };
    let signed = sign_sequencer_receipt(
        &sequencer_key(generation),
        &receipt_kid_for(sequencer_did, generation),
        &payload,
    )
    .unwrap();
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
    .to_string()
}

fn pds_repo_key(did: &str) -> atproto_spaces::kem::P256SecretKey {
    let mut h = Sha256::new();
    h.update(b"test-pds-repo-key:");
    h.update(did.as_bytes());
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

fn pds_repo_op(op: String, a: String, b: String, c: String, d: String) -> String {
    use atproto_spaces::kem::encode_p256_did_key;
    use atproto_spaces::tokens::SpaceSigningKey;
    use catbird_mls::labyrinth::repo_proof::{
        build_repo_proof_car_v1, encode_atproto_json_record_dagcbor,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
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
            let sk = SpaceSigningKey::from_p256_secret(&pds_repo_key(&a), "#atproto");
            let rev = pds_tid(REV_SEQ.fetch_add(1, Ordering::Relaxed));
            let (_, car) =
                build_repo_proof_car_v1(&a, &rev, &[(format!("{b}/{c}"), dagcbor)], &sk).unwrap();
            STANDARD.encode(car)
        }
        other => panic!("unknown op: {other}"),
    }
}

fn install_perf_ds() -> RestoreGuard {
    let methods: Vec<Value> = (1..=2)
        .map(|generation| {
            let point = sequencer_key(generation)
                .verifying_key()
                .to_encoded_point(false);
            json!({
                "id": receipt_kid_for(SEQUENCER, generation),
                "type": "JsonWebKey2020",
                "controller": SEQUENCER,
                "publicKeyJwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
                    "y": URL_SAFE_NO_PAD.encode(point.y().unwrap()),
                },
            })
        })
        .collect();
    let did_doc = json!({"id": SEQUENCER, "verificationMethod": methods}).to_string();
    let receipt = Closure::<dyn Fn(String) -> String>::new(receipt_for);
    let repo_op =
        Closure::<dyn Fn(String, String, String, String, String) -> String>::new(pds_repo_op);
    installPerfDs(
        receipt.as_ref().unchecked_ref(),
        repo_op.as_ref().unchecked_ref(),
        &did_doc,
    );
    receipt.forget();
    repo_op.forget();
    RestoreGuard
}

async fn open_client(did: &str, device_id: &str) -> WasmMlsClient {
    let client = WasmMlsClient::open_async(
        did.into(),
        device_id.into(),
        SEQUENCER.into(),
        "https://ds.catbird.test".into(),
        "https://pds.catbird.test".into(),
        "ab".repeat(32),
    )
    .await
    .unwrap();
    client.set_auth_token(Some("session".into()));
    client
}

fn account_db(did: &str) -> WasmAccountDb<Rc<SqliteConn>> {
    let path = format!(
        "catbird-mls/{}.db",
        hex::encode(Sha256::digest(did.as_bytes()))
    );
    WasmAccountDb::new(Rc::new(SqliteConn::open(&path, &"ab".repeat(32)).unwrap()))
}

fn device_signer(db: &WasmAccountDb<Rc<SqliteConn>>) -> SignatureKeyPair {
    let raw = db
        .backend()
        .get_labyrinth_state("device_signer_json")
        .unwrap();
    serde_json::from_slice(&raw.expect("enrolled signer")).unwrap()
}

fn credential(did: &str, device_id: &str, signer: &SignatureKeyPair) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(format!("{did}#{device_id}").into_bytes()).into(),
        signature_key: signer.public().into(),
    }
}

fn capabilities() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

async fn enroll(did: &str, device_id: &str) {
    let client = open_client(did, device_id).await;
    let scopes = serde_wasm_bindgen::to_value(&REQUIRED_LABYRINTH_OAUTH_SCOPES).unwrap();
    client.enroll_device(true, scopes).await.unwrap();
}

fn seed_one_group(
    alice_did: &str,
    alice_db: &WasmAccountDb<Rc<SqliteConn>>,
    bob_did: &str,
    bob_db: &WasmAccountDb<Rc<SqliteConn>>,
    cid: &str,
    title: &str,
) {
    let creator_signer = device_signer(alice_db);
    let creator_mls = alice_db.openmls_provider().unwrap();
    let bob_signer = device_signer(bob_db);
    let bob_kp = KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .build(
            CIPHERSUITE,
            &bob_db.openmls_provider().unwrap(),
            &bob_signer,
            credential(bob_did, BOB_DEVICE, &bob_signer),
        )
        .unwrap()
        .key_package()
        .clone();

    let create = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .use_ratchet_tree_extension(true)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(5)
        .sender_ratchet_configuration(
            catbird_mls::GroupConfig::default().sender_ratchet_configuration(),
        )
        .build();
    let group_id = [
        uuid::Uuid::new_v4().into_bytes(),
        uuid::Uuid::new_v4().into_bytes(),
    ]
    .concat();
    let mut group = MlsGroup::new_with_group_id(
        &creator_mls,
        &creator_signer,
        &create,
        GroupId::from_slice(&group_id),
        credential(alice_did, ALICE_DEVICE, &creator_signer),
    )
    .unwrap();
    let (_, welcome, _) = group
        .add_members(&creator_mls, &creator_signer, &[bob_kp])
        .unwrap();
    group.merge_pending_commit(&creator_mls).unwrap();

    let welcome =
        MlsMessageIn::tls_deserialize_exact(welcome.tls_serialize_detached().unwrap()).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
        panic!("expected Welcome");
    };
    let join = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(5)
        .sender_ratchet_configuration(
            catbird_mls::GroupConfig::default().sender_ratchet_configuration(),
        )
        .build();
    let bob_mls = bob_db.openmls_provider().unwrap();
    StagedWelcome::new_from_welcome(&bob_mls, &join, welcome, None)
        .unwrap()
        .into_group(&bob_mls)
        .unwrap();

    let (init_gch, init_ctag) =
        chat_wire::compute_group_context_hash_and_tag(&group, &creator_mls).unwrap();
    let meta_key = derive_metadata_key_from_group(
        &mut group,
        creator_mls.crypto(),
        creator_mls.storage(),
        &group_id,
        1,
    )
    .unwrap();
    let convo_uuid = uuid::Uuid::parse_str(cid).unwrap();
    let initial_snapshot = chat_wire::build_encrypted_metadata_snapshot_json(
        &meta_key,
        &group_id,
        &convo_uuid,
        0,
        1,
        &init_gch,
        &init_ctag,
        &uuid::Uuid::new_v4().to_string(),
        1,
        1,
        alice_did,
        ALICE_DEVICE,
        1,
        creator_signer.public(),
        title,
        "Perf benchmark room",
        None,
    )
    .unwrap();

    let mut coords_json = String::new();
    for db in [alice_db, bob_db] {
        let mls = db.openmls_provider().unwrap();
        let stored = MlsGroup::load(mls.storage(), &GroupId::from_slice(&group_id))
            .unwrap()
            .unwrap();
        let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(&stored, &mls).unwrap();
        let coordinates = chat_wire::canonicalize_wire_coordinate(
            &json!({
                "conversationId": cid,
                "generation": 0,
                "stateVersion": 0,
                "lifecycle": "active",
                "groupId": STANDARD.encode(&group_id),
                "epoch": 1,
                "groupContextHash": STANDARD.encode(gch),
                "confirmationTag": STANDARD.encode(ctag),
            }),
            Some(cid),
        )
        .unwrap();
        coords_json = coordinates.to_string();
        db.write_tx(|tx| {
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.into(),
                group_id: group_id.clone(),
                generation: 0,
                epoch: 1,
                last_seq: 1,
                sequencer_did: SEQUENCER.into(),
                space_uri: None,
                title: Some(title.into()),
                unread_count: 0,
                updated_at_ms: 1_700_000_000_000,
            })?;
            tx.put_account_meta(
                &format!("conversation_coords:{cid}"),
                &coordinates.to_string(),
                0,
            )?;
            tx.put_account_meta(&format!("conversation_kind:{cid}"), "group", 0)?;
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(cid),
                &json!({
                    alice_did: { "status": "active", "role": "admin" },
                    bob_did: { "status": "active", "role": "member" },
                })
                .to_string(),
                0,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{cid}"),
                &initial_snapshot.to_string(),
                0,
            )
        })
        .unwrap();
    }
    openPerfConvo(cid, &coords_json);
}

fn fresh_plc_did(prefix: &str) -> String {
    const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut rand_bytes = [0u8; 24];
    getrandom::getrandom(&mut rand_bytes).unwrap();
    let mut suffix = String::with_capacity(24);
    suffix.push_str(prefix);
    while suffix.len() < 24 {
        let b = rand_bytes[suffix.len()] as usize;
        suffix.push(B32[b & 31] as char);
    }
    format!("did:plc:{}", &suffix[..24])
}

#[wasm_bindgen_test]
async fn benchmark_wasm_chat_hotpaths() {
    let _guard = install_perf_ds();
    let alice_did = fresh_plc_did("perfali");
    let bob_did = fresh_plc_did("perfbob");

    enroll(&alice_did, ALICE_DEVICE).await;
    enroll(&bob_did, BOB_DEVICE).await;

    let conv_count = 20usize;
    let cids: Vec<String> = (0..conv_count)
        .map(|_| uuid::Uuid::new_v4().to_string())
        .collect();
    {
        let alice_db = account_db(&alice_did);
        let bob_db = account_db(&bob_did);
        for (idx, cid) in cids.iter().enumerate() {
            seed_one_group(
                &alice_did,
                &alice_db,
                &bob_did,
                &bob_db,
                cid,
                &format!("Room #{idx}"),
            );
        }
    }

    let alice = open_client(&alice_did, ALICE_DEVICE).await;
    let bob = open_client(&bob_did, BOB_DEVICE).await;
    let primary_cid = &cids[0];

    // Warm up DID cache / SQLite page cache with 1 message.
    alice
        .send_message(
            primary_cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "warmup".into(),
        )
        .await
        .unwrap();
    assert_eq!(bob.sync().await.unwrap(), 1);

    // 1. Burst decrypt + OPFS persist: 30 messages x 3 rounds
    let burst_size = 30usize;
    let mut burst_samples_ms = Vec::new();
    for round in 0..3 {
        for m in 0..burst_size {
            alice
                .send_message(
                    primary_cid.clone(),
                    uuid::Uuid::new_v4().to_string(),
                    format!("burst-{round}-msg-{m}: hello from OpenMLS X-Wing over OPFS!"),
                )
                .await
                .unwrap();
        }
        resetPerfCounts();
        let t0 = perfNowMs();
        let applied = bob.sync().await.unwrap();
        let elapsed = perfNowMs() - t0;
        assert_eq!(applied as usize, burst_size);
        burst_samples_ms.push(elapsed);
    }
    burst_samples_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let burst_p50 = burst_samples_ms[burst_samples_ms.len() / 2];

    // 1b. Pure 30-message burst via targeted syncConversation(cid)
    for m in 0..burst_size {
        alice
            .send_message(
                primary_cid.clone(),
                uuid::Uuid::new_v4().to_string(),
                format!("targeted-burst-msg-{m}: hello from OpenMLS X-Wing over OPFS!"),
            )
            .await
            .unwrap();
    }
    resetPerfCounts();
    let t0 = perfNowMs();
    let applied_tburst = bob.sync_conversation(primary_cid.clone()).await.unwrap();
    let targeted_burst_ms = perfNowMs() - t0;
    assert_eq!(applied_tburst as usize, burst_size);
    let targeted_burst_counts = getPerfCountsJson();

    // 2. Sidebar load across 20 conversations (legacy 3N calls + JSON.stringify/parse)
    let mut legacy_sidebar_samples = Vec::new();
    for _ in 0..5 {
        let t0 = perfNowMs();
        let rows_js = plainRoundtrip(bob.list_conversations(None, 100).unwrap());
        let rows_arr = js_sys::Array::from(&rows_js);
        for item in rows_arr.iter() {
            let row = plainRoundtrip(item);
            let cid = js_sys::Reflect::get(&row, &"conversation_id".into())
                .unwrap()
                .as_string()
                .unwrap();
            let _members = plainRoundtrip(bob.list_members(cid.clone()).unwrap());
            let _meta = plainRoundtrip(bob.get_group_metadata(cid.clone()).unwrap());
            let _msgs = plainRoundtrip(bob.list_messages(cid, None, 1).unwrap());
        }
        let elapsed = perfNowMs() - t0;
        assert_eq!(rows_arr.length() as usize, conv_count);
        legacy_sidebar_samples.push(elapsed);
    }
    legacy_sidebar_samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let legacy_sidebar_p50 = legacy_sidebar_samples[legacy_sidebar_samples.len() / 2];

    // 2b. Sidebar load across 20 conversations via batched listConversationsDetailed
    let mut detailed_sidebar_samples = Vec::new();
    for _ in 0..5 {
        let t0 = perfNowMs();
        let detailed_js = bob.list_conversations_detailed(None, 100).unwrap();
        let detailed_arr = js_sys::Array::from(&detailed_js);
        let elapsed = perfNowMs() - t0;
        assert_eq!(detailed_arr.length() as usize, conv_count);
        detailed_sidebar_samples.push(elapsed);
    }
    detailed_sidebar_samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let detailed_sidebar_p50 = detailed_sidebar_samples[detailed_sidebar_samples.len() / 2];

    // 3a. Active-room 1-message catchup among 20 conversations via full sync()
    alice
        .send_message(
            primary_cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "single-msg-catchup-full".into(),
        )
        .await
        .unwrap();
    resetPerfCounts();
    let t0 = perfNowMs();
    let applied_catchup = bob.sync().await.unwrap();
    let full_sync_catchup_ms = perfNowMs() - t0;
    assert_eq!(applied_catchup, 1);
    let full_sync_counts = getPerfCountsJson();

    // 3b. Active-room 1-message catchup among 20 conversations via syncConversation(cid)
    alice
        .send_message(
            primary_cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "single-msg-catchup-targeted".into(),
        )
        .await
        .unwrap();
    resetPerfCounts();
    let t0 = perfNowMs();
    let applied_targeted = bob.sync_conversation(primary_cid.clone()).await.unwrap();
    let targeted_catchup_ms = perfNowMs() - t0;
    assert_eq!(applied_targeted, 1);
    let targeted_counts = getPerfCountsJson();

    // 3c. Idle active-room poll via syncConversation(cid) (0 new messages)
    resetPerfCounts();
    let t0 = perfNowMs();
    let applied_idle = bob.sync_conversation(primary_cid.clone()).await.unwrap();
    let targeted_idle_ms = perfNowMs() - t0;
    assert_eq!(applied_idle, 0);
    let idle_counts = getPerfCountsJson();

    // 4. Repeated acknowledgeEntriesUpTo at already-acked seq (5 calls)
    resetPerfCounts();
    let t0 = perfNowMs();
    for _ in 0..5 {
        bob.acknowledge_entries_up_to(primary_cid.clone(), 92)
            .await
            .unwrap();
    }
    let repeat_ack_ms = perfNowMs() - t0;
    let repeat_ack_counts = getPerfCountsJson();

    console_log!(
        "[PERF_WASM] burst_30_full_p50_ms={:.2} | burst_30_targeted_ms={:.2} ({:.2}ms/msg, counts={}) | sidebar_20_p50_ms={:.2} -> {:.2} | catchup_1msg_20rooms_ms={:.2} (counts={}) -> {:.2} (counts={}) | idle_poll_ms={:.2} (counts={}) | repeat_ack_5x_ms={:.2} (counts={})",
        burst_p50,
        targeted_burst_ms,
        targeted_burst_ms / (burst_size as f64),
        targeted_burst_counts,
        legacy_sidebar_p50,
        detailed_sidebar_p50,
        full_sync_catchup_ms,
        full_sync_counts,
        targeted_catchup_ms,
        targeted_counts,
        targeted_idle_ms,
        idle_counts,
        repeat_ack_ms,
        repeat_ack_counts,
    );
}

#[wasm_bindgen_test]
async fn list_conversations_detailed_picks_newest_message_on_groupless_fallback() {
    use catbird_mls::storage::MessageRow;

    SqliteConn::initialize_opfs().await.unwrap();
    let owner_did = fresh_plc_did("restoredown");
    let peer_did = fresh_plc_did("restoredper");
    let cid = uuid::Uuid::new_v4().to_string();
    let group_id = vec![0x42u8; 32];

    {
        let db = account_db(&owner_did);
        db.write_tx(|tx| {
            tx.upsert_conversation(&ConversationRow {
                conversation_id: cid.clone(),
                group_id: group_id.clone(),
                generation: 0,
                epoch: 1,
                last_seq: 3,
                sequencer_did: SEQUENCER.into(),
                space_uri: None,
                title: Some("Restored Thread".into()),
                unread_count: 2,
                updated_at_ms: 1_700_000_003_000,
            })?;
            for (seq, text, ts) in [
                (1i64, "oldest-msg-seq-1", 1_700_000_001_000i64),
                (2i64, "middle-msg-seq-2", 1_700_000_002_000i64),
                (3i64, "newest-msg-seq-3", 1_700_000_003_000i64),
            ] {
                tx.insert_message(&MessageRow {
                    message_id: uuid::Uuid::new_v4().to_string(),
                    conversation_id: cid.clone(),
                    group_id: group_id.clone(),
                    epoch: 1,
                    seq,
                    sender_did: peer_did.clone(),
                    sender_device_id: BOB_DEVICE.into(),
                    plaintext_json: json!({"text": text}).to_string(),
                    created_at_ms: ts,
                    is_own: false,
                })?;
            }
            Ok(())
        })
        .unwrap();
    }

    let client = open_client(&owner_did, ALICE_DEVICE).await;
    let detailed_js = client.list_conversations_detailed(None, 100).unwrap();
    let detailed_arr = js_sys::Array::from(&detailed_js);
    assert_eq!(detailed_arr.length(), 1);
    let item = detailed_arr.get(0);
    let last_json = js_sys::Reflect::get(&item, &"lastMessagePlaintextJson".into())
        .unwrap()
        .as_string()
        .expect("lastMessagePlaintextJson must be populated");
    assert!(
        last_json.contains("newest-msg-seq-3"),
        "expected newest seq=3 message on groupless fallback, got {last_json}"
    );
    let last_ts = js_sys::Reflect::get(&item, &"lastMessageCreatedAtMs".into())
        .unwrap()
        .as_f64()
        .unwrap();
    assert_eq!(last_ts, 1_700_000_003_000.0);
    let members_arr = js_sys::Array::from(&js_sys::Reflect::get(&item, &"members".into()).unwrap());
    let inferred: Vec<String> = members_arr.iter().filter_map(|v| v.as_string()).collect();
    assert!(inferred.contains(&peer_did) && inferred.contains(&owner_did));
}

#[wasm_bindgen_test]
async fn inventory_retry_after_is_scoped_to_signed_discovery() {
    let _guard = install_perf_ds();
    let alice = fresh_plc_did("inventoryalice");
    let bob = fresh_plc_did("inventorybob");
    enroll(&alice, ALICE_DEVICE).await;
    enroll(&bob, BOB_DEVICE).await;
    let cid = uuid::Uuid::new_v4().to_string();
    {
        let alice_db = account_db(&alice);
        let bob_db = account_db(&bob);
        seed_one_group(&alice, &alice_db, &bob, &bob_db, &cid, "Inventory");
    }
    let alice = open_client(&alice, ALICE_DEVICE).await;
    let bob_did = bob;
    let bob = open_client(&bob_did, BOB_DEVICE).await;
    resetPerfCounts();
    setInventoryFault("RateLimited", 429, "900");
    assert!(bob
        .sync()
        .await
        .unwrap_err()
        .as_string()
        .unwrap()
        .contains("RateLimited"));
    setInventoryFault("", 0, "");

    alice
        .send_message(
            cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "room update".into(),
        )
        .await
        .unwrap();
    assert_eq!(bob.sync_conversation(cid.clone()).await.unwrap(), 1);
    drop(bob);
    let bob = open_client(&bob_did, BOB_DEVICE).await;
    advancePerfClock(600_000);
    assert!(bob
        .prepare_subscription_ticket()
        .await
        .unwrap_err()
        .as_string()
        .unwrap()
        .contains("RateLimited"));
    assert!(bob.sync().await.is_err());
    let counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(counts["blue.catbird.chat.getConversations"], 1);
    assert_eq!(
        counts["getServiceAuth:blue.catbird.chat.getConversations"],
        1
    );
    assert!(counts["blue.catbird.chat.getEntries"].as_u64().unwrap() > 0);

    // The other account can already use the same service. Bob retries after the advertised deadline.
    alice.sync().await.unwrap();
    let counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    let before_expiration = counts["blue.catbird.chat.getConversations"]
        .as_u64()
        .unwrap();
    assert!(before_expiration > 1);
    advancePerfClock(901_000);
    bob.sync().await.unwrap();
    let counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert!(
        counts["blue.catbird.chat.getConversations"]
            .as_u64()
            .unwrap()
            > before_expiration
    );

    // Neither an unrelated refusal nor an unusable hint installs a cooldown.
    for (code, status, hint) in [
        ("InvalidRequest", 429, "900"),
        ("RateLimited", 503, "900"),
        ("RateLimited", 429, ""),
        ("RateLimited", 429, "0"),
    ] {
        setInventoryFault(code, status, hint);
        assert!(bob.sync().await.is_err());
        setInventoryFault("", 0, "");
        bob.sync().await.unwrap();
    }
}

#[wasm_bindgen_test]
async fn round2_wire_protocol_speedups_and_jti_invariants() {
    let _guard = install_perf_ds();
    let alice_did = fresh_plc_did("r2alice");
    let bob_did = fresh_plc_did("r2bob");

    enroll(&alice_did, ALICE_DEVICE).await;
    enroll(&bob_did, BOB_DEVICE).await;

    let cid = uuid::Uuid::new_v4().to_string();
    {
        let alice_db = account_db(&alice_did);
        let bob_db = account_db(&bob_did);
        seed_one_group(&alice_did, &alice_db, &bob_did, &bob_db, &cid, "WP Room");
    }

    let alice = open_client(&alice_did, ALICE_DEVICE).await;
    let bob = open_client(&bob_did, BOB_DEVICE).await;

    // Warm peer/receipt caches with initial message + sync (also verifies WP-2 `includeState=true`).
    alice
        .send_message(
            cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "hello-1".into(),
        )
        .await
        .unwrap();
    resetPerfCounts();
    assert_eq!(bob.sync().await.unwrap(), 1);
    let wp2_counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        wp2_counts.get("blue.catbird.chat.getConversationState"),
        None,
        "WP-2: includeState=true must eliminate separate getConversationState HTTP calls"
    );

    // WP-4: Pre-warm send service-auth token -> 1st send makes 0 getServiceAuth calls,
    // 2nd send without re-warming mints a fresh token (0 jti reuse under ENFORCE_JTI=true).
    resetPerfCounts();
    assert!(alice.warm_send_service_auth().await.unwrap());
    // Repeated warm within <30s threshold must coalesce to 0 extra getServiceAuth calls.
    assert!(alice.warm_send_service_auth().await.unwrap());
    let warm_counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        warm_counts["getServiceAuth:blue.catbird.chat.sendMessage"].as_u64(),
        Some(1)
    );

    resetPerfCounts();
    let t_warm_send = perfNowMs();
    alice
        .send_message(
            cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "wp1-inline-push-seq-3".into(),
        )
        .await
        .unwrap();
    let warm_send_ms = perfNowMs() - t_warm_send;
    let first_send_counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        first_send_counts.get("getServiceAuth:blue.catbird.chat.sendMessage"),
        None,
        "WP-4: pre-warmed sendMessage must execute in 0 getServiceAuth RTTs"
    );
    assert_eq!(
        first_send_counts["blue.catbird.chat.sendMessage"].as_u64(),
        Some(1)
    );

    // WP-1: Bob ingests seq=3 directly from `messageAvailableEvent.entry` in 0 HTTP RTTs!
    let latest_entry: Value = serde_json::from_str(&getLatestEntryJson(&cid)).unwrap();
    assert_eq!(latest_entry["seq"].as_i64(), Some(3));
    let live_envelope = json!({
        "previousCursor": "10",
        "cursor": "11",
        "createdAt": "2026-11-30T12:00:00.000Z",
        "payload": {
            "$type": "blue.catbird.chat.defs#messageAvailableEvent",
            "conversationId": cid,
            "seq": 3,
            "entry": latest_entry,
            "sequencerReceipt": latest_entry["sequencerReceipt"],
        }
    });
    resetPerfCounts();
    let t_wp1 = perfNowMs();
    let wp1_out: Value = serde_wasm_bindgen::from_value(
        bob.ingest_live_event(live_envelope.to_string())
            .await
            .unwrap(),
    )
    .unwrap();
    let wp1_ms = perfNowMs() - t_wp1;
    let wp1_counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(wp1_out["applied"].as_u64(), Some(1));
    assert_eq!(wp1_out["usedInlineEntry"].as_bool(), Some(true));
    assert_eq!(
        wp1_counts,
        json!({}),
        "WP-1: inline messageAvailableEvent push must make 0 HTTP calls"
    );

    // WP-3: Bob has unacked seq=3 (`last_seq=3 > acked_seq=2`). Bob warms send auth and replies:
    // `sendMessage` piggybacks `acknowledge` (upToSeq=3) and advances `acked_seq` in 0 extra RTTs!
    assert!(bob.warm_send_service_auth().await.unwrap());
    resetPerfCounts();
    let t_wp3 = perfNowMs();
    bob.send_message(
        cid.clone(),
        uuid::Uuid::new_v4().to_string(),
        "bob-reply-piggybacks-ack".into(),
    )
    .await
    .unwrap();
    let wp3_reply_ms = perfNowMs() - t_wp3;
    let wp3_counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        wp3_counts,
        json!({ "blue.catbird.chat.sendMessage": 1 }),
        "WP-3 + WP-4: pre-warmed reply with piggybacked ack must execute in 1 HTTP call total"
    );
    assert_eq!(getAckedSeq(&cid, BOB_DEVICE), 3);

    // Confirm Bob's local `acked_seq` watermark advanced so acknowledgeEntriesUpTo(3) is a 0-RTT no-op.
    resetPerfCounts();
    bob.acknowledge_entries_up_to(cid.clone(), 3).await.unwrap();
    assert_eq!(getPerfCountsJson(), "{}");

    // Verify WP-2 backward-compatible fallback when a server omits `conversationState`
    // (run after WP-1 so `sync()`'s `acf_314eb14b` PDS device-key cache reset does not evict
    // the warm peer key cache before the 0-RTT inline push assertion).
    setOmitInlineState(true);
    resetPerfCounts();
    assert_eq!(bob.sync().await.unwrap(), 0);
    let fallback_counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        fallback_counts["blue.catbird.chat.getConversationState"].as_u64(),
        Some(1),
        "WP-2 fallback must query getConversationState when omitted from getEntries"
    );
    setOmitInlineState(false);
    setStrictLegacy(true);
    resetPerfCounts();
    assert_eq!(bob.sync_conversation(cid.clone()).await.unwrap(), 0);
    let legacy: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(legacy["blue.catbird.chat.getEntries"], 2);
    assert_eq!(legacy["getServiceAuth:blue.catbird.chat.getEntries"], 2);
    assert_eq!(legacy["blue.catbird.chat.getConversationState"], 1);
    setStrictLegacy(false);

    // Security check 1 (WP-4): Auth rotation must immediately evict any staged warm token.
    assert!(alice.warm_send_service_auth().await.unwrap());
    alice.set_auth_token(Some("rotated-session".into()));
    resetPerfCounts();
    alice
        .send_message(
            cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "after-rotate".into(),
        )
        .await
        .unwrap();
    let rotated_counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        rotated_counts["getServiceAuth:blue.catbird.chat.sendMessage"].as_u64(),
        Some(1),
        "WP-4: session rotation must evict stale pre-warmed token"
    );

    // Alice catches up on Bob's reply (seq=4) + own seq=5, then sends seq=6 for forged + gap tests.
    let _ = alice.sync_conversation(cid.clone()).await.unwrap();
    alice
        .send_message(
            cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "gap-seq-6".into(),
        )
        .await
        .unwrap();
    let seq6_entry: Value = serde_json::from_str(&getLatestEntryJson(&cid)).unwrap();
    assert_eq!(seq6_entry["seq"].as_i64(), Some(6));

    // Security check 2 (WP-1): Sequence gap (Bob is at seq=4, receives event for seq=6)
    // must fall back to `getEntries` and reconcile seq=5 + seq=6 cleanly.
    resetPerfCounts();
    let gap_out: Value = serde_wasm_bindgen::from_value(
        bob.ingest_live_event(
            json!({
                "$type": "blue.catbird.chat.defs#messageAvailableEvent",
                "conversationId": cid,
                "seq": 6,
                "entry": seq6_entry,
            })
            .to_string(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(gap_out["usedInlineEntry"].as_bool(), Some(false));
    assert_eq!(gap_out["applied"].as_u64(), Some(2));

    // Security check 3 (WP-1): Forged outer Ed25519 signature at `local_synced_seq + 1`
    // must fail closed with 0 DB state mutation!
    alice
        .send_message(
            cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "forged-target-seq-7".into(),
        )
        .await
        .unwrap();
    let mut forged_entry: Value = serde_json::from_str(&getLatestEntryJson(&cid)).unwrap();
    forged_entry["signedRequest"]["signature"] = json!(STANDARD.encode([0xAAu8; 64]));
    let forged_err = bob
        .ingest_live_event(
            json!({
                "$type": "blue.catbird.chat.defs#messageAvailableEvent",
                "conversationId": cid,
                "seq": 7,
                "entry": forged_entry,
            })
            .to_string(),
        )
        .await;
    assert!(
        forged_err.is_err(),
        "WP-1: forged outer Ed25519 signature must fail closed"
    );

    // Security check 4 (WP-3 + I14): When `backup_enabled && archive_established` is active and
    // `labyrinth_queue` holds an unflushed item (e.g. witness copy of valid seq=7 ingested via WP-1),
    // NEITHER `acknowledge_entries_up_to` NOR `send_message` piggybacked ack may advance `acked_seq`
    // to seq=7 before Spaces archive upload completes!
    let valid_seq7: Value = serde_json::from_str(&getLatestEntryJson(&cid)).unwrap();
    let seq7_out: Value = serde_wasm_bindgen::from_value(
        bob.ingest_live_event(
            json!({
                "$type": "blue.catbird.chat.defs#messageAvailableEvent",
                "conversationId": cid,
                "seq": 7,
                "entry": valid_seq7,
                "sequencerReceipt": valid_seq7["sequencerReceipt"],
            })
            .to_string(),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(seq7_out["usedInlineEntry"].as_bool(), Some(true));
    assert_eq!(seq7_out["applied"].as_u64(), Some(1));
    assert_eq!(
        getAckedSeq(&cid, BOB_DEVICE),
        6,
        "before seq=7 ack, Bob acked up to seq=6"
    );

    // Mark Bob's Labyrinth archive as established while keeping seq=7 queued in `labyrinth_queue`.
    drop(bob);
    {
        let bob_db = account_db(&bob_did);
        let status = catbird_mls::client::LabyrinthBackupStatus {
            backup_enabled: true,
            archive_established: true,
            mailbox_space_uri: format!("at:space/{bob_did}/blue.catbird.partridge.mailbox/self"),
            has_recovery_code: false,
            has_passkey_prf: false,
            recovery_needs_attention: false,
            recovery_generation: 0,
            epoch_seq: 1,
            active_device_ids: vec![BOB_DEVICE.to_string()],
            recovery_method_stale: false,
            rotation_exclusions: Vec::new(),
            pending_directory_epoch: None,
            directory_publication_stalled: false,
            directory_publication_retry_count: 0,
            directory_publication_error: None,
        };
        let status_bytes = serde_json::to_vec(&status).unwrap();
        bob_db
            .write_tx(|tx| tx.put_account_meta("dummy_flush_gate", "1", 1))
            .unwrap();
        bob_db
            .write_tx(|tx| tx.put_labyrinth_state("status_json", &status_bytes, 1))
            .unwrap();
        let queued = bob_db
            .backend()
            .list_labyrinth_queue(Some(&cid), 100)
            .unwrap();
        assert!(
            queued.iter().any(|r| r.seq == 7),
            "WP-1 witness copy at seq=7 must be queued in labyrinth_queue"
        );
    }
    let bob = open_client(&bob_did, BOB_DEVICE).await;

    // 4a. `acknowledge_entries_up_to(cid, 7)` must clamp below unflushed seq=7 (`<= 6` == already acked -> 0 HTTP calls).
    resetPerfCounts();
    bob.acknowledge_entries_up_to(cid.clone(), 7).await.unwrap();
    assert_eq!(
        getAckedSeq(&cid, BOB_DEVICE),
        6,
        "I14: acknowledgeEntriesUpTo must clamp strictly below unflushed labyrinth_queue seq=7"
    );
    assert_eq!(getPerfCountsJson(), "{}");

    // 4b. `bob.send_message` (WP-3) must ALSO clamp piggybacked `acknowledge` strictly below unflushed seq=7!
    bob.send_message(
        cid.clone(),
        uuid::Uuid::new_v4().to_string(),
        "reply-while-seq7-unflushed".into(),
    )
    .await
    .unwrap();
    assert_eq!(
        getAckedSeq(&cid, BOB_DEVICE),
        6,
        "I14: WP-3 piggybacked sendMessage.acknowledge must never advance acked_seq past unflushed seq=7"
    );

    // A legacy service accepts the signed send but ignores its optional acknowledgement.
    let peer_entry: Value = serde_json::from_str(&getLatestEntryJson(&cid)).unwrap();
    alice
        .ingest_live_event(
            json!({
                "$type": "blue.catbird.chat.defs#messageAvailableEvent",
                "conversationId": cid,
                "seq": peer_entry["seq"],
                "entry": peer_entry,
                "sequencerReceipt": peer_entry["sequencerReceipt"],
            })
            .to_string(),
        )
        .await
        .unwrap();
    let before = getAckedSeq(&cid, ALICE_DEVICE);
    assert!(i64::from(before) < peer_entry["seq"].as_i64().unwrap());
    setStrictLegacy(true);
    resetPerfCounts();
    alice
        .send_message(
            cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "legacy reply".into(),
        )
        .await
        .unwrap();
    let counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(counts["blue.catbird.chat.sendMessage"], 1);
    assert_eq!(getAckedSeq(&cid, ALICE_DEVICE), before);
    assert_eq!(alice.sync_conversation(cid.clone()).await.unwrap(), 0);
    assert!(i64::from(getAckedSeq(&cid, ALICE_DEVICE)) >= peer_entry["seq"].as_i64().unwrap());
    setStrictLegacy(false);

    // Multi-page `getEntries` catch-up must only request `includeState=true` and `deletionsAfter`
    // on page 0 so subsequent catch-up pages skip redundant state snapshots (`163cea11`).
    alice
        .send_message(
            cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "paginated-page-1-entry".into(),
        )
        .await
        .unwrap();
    setEntriesPageLimit(1);
    resetPerfCounts();
    assert_eq!(bob.sync_conversation(cid.clone()).await.unwrap(), 2);
    let paged_counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        paged_counts["blue.catbird.chat.getEntries"].as_u64(),
        Some(2),
        "paginated catch-up of 2 entries with page limit 1 must fetch 2 pages"
    );
    assert_eq!(
        paged_counts["getEntries.includeState"].as_u64(),
        Some(1),
        "includeState=true must only be sent on page 0 of paginated getEntries catch-up"
    );
    assert_eq!(
        paged_counts["getEntries.deletionsAfter"].as_u64(),
        Some(1),
        "deletionsAfter must only be sent on page 0 of paginated getEntries catch-up"
    );
    assert_eq!(
        paged_counts.get("blue.catbird.chat.getConversationState"),
        None,
        "page-0 inline conversationState must avoid fallback getConversationState"
    );
    setEntriesPageLimit(0);

    console_log!(
        "[PERF_WASM_R2] wp1_0rtt_push_decrypt_ms={:.2} (0 HTTP calls) | wp4_prewarmed_send_ms={:.2} (1 HTTP call) | wp3_wp4_reply_with_piggybacked_ack_ms={:.2} (1 HTTP call total)",
        wp1_ms,
        warm_send_ms,
        wp3_reply_ms,
    );
}

#[wasm_bindgen_test]
async fn per_nsid_token_pool_pipelining_and_invalidation() {
    let _guard = install_perf_ds();
    let alice_did = fresh_plc_did("poolalice");
    let bob_did = fresh_plc_did("poolbob");

    enroll(&alice_did, ALICE_DEVICE).await;
    enroll(&bob_did, BOB_DEVICE).await;

    // Seed 8 conversations (> MAX_CONCURRENT_ROOM_TASKS = 6) so multi-room sweeps exercise
    // both initial bounded pre-warming and mid-sweep replenishment.
    let cids: Vec<String> = (0..8).map(|_| uuid::Uuid::new_v4().to_string()).collect();
    {
        let alice_db = account_db(&alice_did);
        let bob_db = account_db(&bob_did);
        for (idx, cid) in cids.iter().enumerate() {
            seed_one_group(
                &alice_did,
                &alice_db,
                &bob_did,
                &bob_db,
                cid,
                &format!("Pool Room {idx}"),
            );
        }
    }

    let alice = open_client(&alice_did, ALICE_DEVICE).await;
    let mut bob = open_client(&bob_did, BOB_DEVICE).await;
    let cid0 = &cids[0];

    // 1. Pooled single-use token consumption for a non-send NSID under ENFORCE_JTI.
    resetPerfCounts();
    assert_eq!(
        bob.warm_service_auth_for_nsid_test("blue.catbird.chat.getEntries", 2)
            .await,
        2
    );
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.getEntries"),
        2
    );
    let warm_counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        warm_counts["getServiceAuth:blue.catbird.chat.getEntries"].as_u64(),
        Some(2)
    );

    // First two getEntries calls consume the 2 pooled tokens with 0 getServiceAuth RTTs and 0 JTI reuse.
    resetPerfCounts();
    assert_eq!(bob.sync_conversation(cid0.clone()).await.unwrap(), 0);
    let hit1: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        hit1.get("getServiceAuth:blue.catbird.chat.getEntries"),
        None,
        "1st pooled getEntries call must consume a pre-warmed token with 0 auth RTTs"
    );
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.getEntries"),
        1
    );

    resetPerfCounts();
    assert_eq!(bob.sync_conversation(cid0.clone()).await.unwrap(), 0);
    let hit2: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        hit2.get("getServiceAuth:blue.catbird.chat.getEntries"),
        None,
        "2nd pooled getEntries call must consume the 2nd single-use token with 0 auth RTTs"
    );
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.getEntries"),
        0
    );

    // 3rd call misses the empty pool and mints fresh.
    resetPerfCounts();
    assert_eq!(bob.sync_conversation(cid0.clone()).await.unwrap(), 0);
    let miss: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        miss["getServiceAuth:blue.catbird.chat.getEntries"].as_u64(),
        Some(1),
        "empty pool must fall back to mint_fresh_ds_auth_token"
    );

    // 2. Per-NSID cap (MAX_CONCURRENT_ROOM_TASKS = 6) + 40-second expiry eviction.
    assert_eq!(
        bob.warm_service_auth_for_nsid_test("blue.catbird.chat.getEntries", 10)
            .await,
        6,
        "per-NSID pre-warm must cap at MAX_CONCURRENT_ROOM_TASKS (6)"
    );
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.getEntries"),
        6
    );
    advancePerfClock(40_000);
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.getEntries"),
        0,
        "tokens aged >= 40s must be evicted on access"
    );
    resetPerfCounts();
    assert_eq!(bob.sync_conversation(cid0.clone()).await.unwrap(), 0);
    let after_expiry: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        after_expiry["getServiceAuth:blue.catbird.chat.getEntries"].as_u64(),
        Some(1),
        "expired pooled tokens must never be sent; sync must mint fresh"
    );
    advancePerfClock(0);

    // 3. Session-change invalidation clears pooled tokens across every NSID.
    assert!(bob.warm_send_service_auth().await.unwrap());
    assert_eq!(
        bob.warm_service_auth_for_nsid_test("blue.catbird.chat.getEntries", 2)
            .await,
        2
    );
    assert_eq!(
        bob.warm_service_auth_for_nsid_test("blue.catbird.chat.getConversationState", 1)
            .await,
        1
    );
    bob.set_auth_token(Some("rotated-pool-session".into()));
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.sendMessage"),
        0
    );
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.getEntries"),
        0
    );
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.getConversationState"),
        0
    );

    // 4. Multi-page getEntries catch-up (3 pages) overlaps 1-token lookahead with zero JTI replay errors.
    for i in 0..3 {
        alice
            .send_message(
                cid0.clone(),
                uuid::Uuid::new_v4().to_string(),
                format!("pipelined-page-{i}"),
            )
            .await
            .unwrap();
    }
    setEntriesPageLimit(1);
    resetPerfCounts();
    assert_eq!(bob.sync_conversation(cid0.clone()).await.unwrap(), 3);
    let paged: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        paged["blue.catbird.chat.getEntries"].as_u64(),
        Some(3),
        "3-entry catch-up with page limit 1 must fetch 3 pages"
    );
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.getEntries"),
        1,
        "lookahead pipelining on page_index > 0 must leave 1 fresh lookahead token in the pool"
    );
    setEntriesPageLimit(0);

    // 5. Multi-room concurrent sync() and fulfill_pending_group_leaves() sweeps across 8 rooms
    // (> MAX_CONCURRENT_ROOM_TASKS = 6) with zero JTI reuse and zero RefCell borrow panics.
    for (idx, cid) in cids.iter().enumerate() {
        alice
            .send_message(
                cid.clone(),
                uuid::Uuid::new_v4().to_string(),
                format!("multi-room-msg-{idx}"),
            )
            .await
            .unwrap();
    }
    bob.set_auth_token(Some("multi-room-session".into()));
    resetPerfCounts();
    assert_eq!(bob.sync().await.unwrap(), 8);
    let multi_sync: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(multi_sync["blue.catbird.chat.getEntries"].as_u64(), Some(8));
    assert_eq!(
        multi_sync["getServiceAuth:blue.catbird.chat.getEntries"].as_u64(),
        Some(8),
        "8-room sweep must mint exactly 8 single-use getEntries tokens with zero over-minting"
    );

    resetPerfCounts();
    assert_eq!(bob.fulfill_pending_group_leaves().await.unwrap(), 0);
    let multi_leaves: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(
        multi_leaves["blue.catbird.chat.getConversationState"].as_u64(),
        Some(8)
    );
    assert_eq!(
        multi_leaves["getServiceAuth:blue.catbird.chat.getConversationState"].as_u64(),
        Some(8),
        "8-room leave sweep must mint exactly 8 single-use getConversationState tokens with zero over-minting"
    );

    // 6. Teardown via close() clears all pooled tokens across every NSID.
    assert!(bob.warm_send_service_auth().await.unwrap());
    assert_eq!(
        bob.warm_service_auth_for_nsid_test("blue.catbird.chat.getEntries", 2)
            .await,
        2
    );
    bob.close();
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.sendMessage"),
        0
    );
    assert_eq!(
        bob.pooled_service_auth_count_test("blue.catbird.chat.getEntries"),
        0
    );
}

//! Wave-2 browser WASM integration suite (`W2-C`) over real encrypted OPFS (`sqlite3mc` +
//! `opfs-sahpool`) and an in-worker Rust Nov-12 ATProto Spaces + `D-1` CARv1 `repo_proof` +
//! `mls-ds` fixture.
#![cfg(target_arch = "wasm32")]

mod common;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use atproto_spaces::{
    http_signature::{verify_credential_request, SpaceRequestHeaders},
    kem::{decapsulate_p256, decode_p256_did_key, encode_p256_did_key, P256SecretKey},
    lthash::{compute_dagcbor_cid, LtHash},
    mac::{
        parse_accept_signature, sign_commit_mac, sign_record_mac, MacProfile,
        SpaceMacResponseHeaders, ACCEPT_SIGNATURE_HEADER, SIGNATURE_HEADER, SIGNATURE_INPUT_HEADER,
    },
    star::{validate_canonical_dagcbor_record, write_star_repo, StarRecordEntry},
    tokens::{
        mint_space_token, verify_space_token, SpaceKeyResolver, SpaceSigningKey, SpaceTokenClaims,
        SpaceTokenKind, SpaceVerifyingKey,
    },
    SpaceUri,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use catbird_mls::client::{
    chat_wire, DeviceRevocationReport, EnrollmentReceipt, LabyrinthBackupStatus,
    LabyrinthRevocationOutcome, LeaveConversationOutcome, MailboxReadStateRecord,
    OtcInitiatedSession, OtcPairingCompletion, OtcPairingOffer, RegisteredDeviceInfo,
    UploadedConversationAttachment,
};
use catbird_mls::labyrinth::repo_proof::build_repo_proof_car_v1;
use catbird_mls::metadata::{
    decrypt_metadata_snapshot_plaintext, derive_metadata_key_from_group,
    encrypt_metadata_snapshot_plaintext_with_nonce,
};
use catbird_mls::storage::driver_wasm::{WasmAccountDb, WasmSqlBackend as _};
use catbird_mls::storage::MessageRow;
use catbird_mls::MLSMessagePayload;
use catbird_mls_web::{SqliteConn, WasmMlsClient};
use common::client::{
    account_db_for_device as account_db, device_db_path as db_path_for, did as make_did,
    enroll_client, open_client_with_db_path,
};
use common::fetch::RestoreFetch;
use common::pds::{derived_p256_key, multikey_did_doc, pds_tid as tid};
use common::receipt::{receipt_for_with_key, receipt_kid_for};
use labyrinth::records::EpochPublicDef;
use labyrinth::recovery_code::RecoveryCode;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[wasm_bindgen(inline_js = r#"
let rustDispatch;

export function installWave2Fetch(dispatchFn) {
  rustDispatch = dispatchFn;
  globalThis.fetch = async (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    const headers = [];
    req.headers.forEach((v, k) => headers.push([k, v]));
    const body = (req.method !== 'GET' && req.method !== 'HEAD')
      ? new Uint8Array(await req.clone().arrayBuffer())
      : new Uint8Array(0);
    const raw = rustDispatch(req.method, req.url, JSON.stringify(headers), body);
    const parsed = JSON.parse(raw);
    const binStr = atob(parsed.bodyBase64);
    const bytes = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
    const respHeaders = new Headers();
    for (const [k, v] of parsed.headers) respHeaders.append(k, v);
    const resp = new Response(bytes, { status: parsed.status, headers: respHeaders });
    Object.defineProperty(resp, 'url', { value: req.url });
    return resp;
  };
}
"#)]
extern "C" {
    fn installWave2Fetch(dispatch_fn: &js_sys::Function);
}

const SEQUENCER: &str = common::DEFAULT_SEQUENCER;
const CIPHERSUITE: Ciphersuite = common::CIPHERSUITE;

type SpaceRecordKey = (String, String, String, String);

#[derive(Clone)]
struct StoredRecord {
    value: Value,
    dagcbor: Vec<u8>,
    cid: String,
}

#[derive(Clone)]
struct EnrolledDevice {
    device_id: String,
    key_id: String,
    signature_public_key_b64: String,
    signature_public_key: Vec<u8>,
    auth_generation: i64,
    status: String,
    dr_revision: u32,
    key_packages: Vec<Value>,
    joined_seq: u64,
    removed_seq: Option<u64>,
    revoked_at: Option<String>,
}

#[derive(Clone)]
struct ConversationFixtureState {
    kind: String,
    coordinates: Value,
    participants: Vec<Value>,
    leaves: Vec<Value>,
    pending_leave_requests: Vec<Value>,
    account_deletions: Vec<Value>,
}

#[derive(Default)]
struct Wave2World {
    space_records: BTreeMap<SpaceRecordKey, StoredRecord>,
    space_ops: BTreeMap<(String, String), Vec<Value>>,
    repo_revisions: BTreeMap<(String, String), String>,
    blobs: BTreeMap<(String, String), Vec<u8>>,
    spent_delegations: BTreeSet<String>,
    mailbox_keys: BTreeMap<(String, String), StoredRecord>,
    chat_devices: BTreeMap<(String, String), StoredRecord>,
    chat_device_revocations: BTreeMap<(String, String), StoredRecord>,
    /// Adversarial PDS duplicate `createRecord` + `getRecord` response for `deviceRevocation`
    /// that is not listed in `listRecords`, isolating `publish_pds_device_revocation` checks.
    forged_duplicate_device_revocation: BTreeMap<(String, String), StoredRecord>,
    omit_from_get_own_devices: BTreeSet<String>,
    chat_declarations: BTreeMap<String, StoredRecord>,
    ds_devices: BTreeMap<String, Vec<EnrolledDevice>>,
    epoch_heads: BTreeMap<String, Vec<EpochPublicDef>>,
    convo_seq: BTreeMap<String, u64>,
    convo_entries: BTreeMap<String, Vec<Value>>,
    convo_states: BTreeMap<String, ConversationFixtureState>,
    calls: BTreeMap<String, u32>,
    device_calls: BTreeMap<(String, String), u32>,
    repo_proof_fault: Option<(String, String, &'static str)>,
    did_doc_fault: Option<(String, &'static str)>,
    space_apply_fault: bool,
    /// Refuse only writes that would commit a new backup key epoch.
    epoch_write_fault: bool,
    acknowledgements: BTreeMap<String, i64>,
    epoch_publish_not_authorized_once: bool,
    get_own_devices_fault_once: bool,
    delete_account_fault: bool,
    deleted_accounts: BTreeSet<String>,
    deleted_account_proofs: BTreeMap<String, (Vec<u8>, Vec<u8>)>,
    pds_repo_status_for: BTreeMap<String, (u16, String)>,
    #[allow(clippy::type_complexity)]
    recovery_shares: BTreeMap<(String, [u8; 16]), ([u8; 32], [u8; 32])>,
    blocks_unsupported: bool,
    request_leave_fault: Option<&'static str>,
    sequence: u64,
    used_relay_read_bearers: BTreeSet<String>,
    relay_read_replay_rejects: u64,
}

impl Wave2World {
    fn next_seq(&mut self) -> u64 {
        self.sequence += 1;
        self.sequence
    }
}

thread_local! {
    static WORLD: RefCell<Wave2World> = RefCell::new(Wave2World::default());
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body_base64: String,
}

impl WireResponse {
    fn json(status: u16, body: Value) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), "application/json".into())],
            body_base64: STANDARD.encode(serde_json::to_vec(&body).unwrap()),
        }
    }

    fn bytes(status: u16, content_type: &str, bytes: Vec<u8>) -> Self {
        Self {
            status,
            headers: vec![("content-type".into(), content_type.into())],
            body_base64: STANDARD.encode(bytes),
        }
    }

    fn with_mac(mut self, mac: SpaceMacResponseHeaders) -> Self {
        self.headers
            .push((mac.covered_header_name.into(), mac.covered_header));
        self.headers
            .push((SIGNATURE_INPUT_HEADER.into(), mac.signature_input));
        self.headers.push((SIGNATURE_HEADER.into(), mac.signature));
        self.headers
            .push(("vary".into(), ACCEPT_SIGNATURE_HEADER.into()));
        self
    }
}

struct FixtureKeys;

#[async_trait::async_trait(?Send)]
impl SpaceKeyResolver for FixtureKeys {
    async fn resolve_atproto_key(
        &self,
        issuer: &str,
        _: bool,
    ) -> atproto_spaces::Result<SpaceVerifyingKey> {
        let did = issuer.split('#').next().unwrap();
        if !atproto_spaces::is_valid_did(did) {
            return Err(atproto_spaces::SpacesError::InvalidDid(did.into()));
        }
        Ok(SpaceSigningKey::from_p256_secret(&p256_key(did, b"sign"), "#atproto").verifying_key())
    }
}

fn p256_key(did: &str, purpose: &[u8]) -> P256SecretKey {
    derived_p256_key(b"catbird-wave2-wasm-fixture\0", did, purpose)
}

fn sequencer_signing_key() -> p256::ecdsa::SigningKey {
    // The Spaces crate and this test use different p256 versions; the scalar bytes are common.
    p256::ecdsa::SigningKey::from_slice(&p256_key(SEQUENCER, b"receipt-1").to_bytes()).unwrap()
}

fn canonical_record(value: &Value) -> Result<StoredRecord, String> {
    let typed: petrel_core::Value =
        serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    let dagcbor = petrel_core::to_dag_cbor(&typed).map_err(|e| e.to_string())?;
    validate_canonical_dagcbor_record(&dagcbor).map_err(|e| e.to_string())?;
    Ok(StoredRecord {
        value: value.clone(),
        cid: compute_dagcbor_cid(&dagcbor).to_string(),
        dagcbor,
    })
}

fn complete_sync<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = std::pin::pin!(future);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("sync fixture future unexpectedly yielded Pending"),
    }
}

fn build_did_doc(did: &str, base_endpoint: &str) -> Value {
    let mut extra = Vec::new();
    if did == SEQUENCER {
        let receipt_mb = encode_p256_did_key(&p256_key(did, b"receipt-1").public_key());
        extra.push(json!({
            "id": receipt_kid_for(did, 1),
            "controller": did,
            "type": "Multikey",
            "publicKeyMultibase": receipt_mb.strip_prefix("did:key:").unwrap(),
        }));
    }
    multikey_did_doc(
        did,
        base_endpoint,
        &p256_key(did, b"sign"),
        Some(&p256_key(did, b"kem")),
        extra,
    )
}

fn mint_i13_receipt(
    body: &Value,
    seq: u64,
    entry_id_override: Option<&str>,
    control: bool,
) -> Value {
    let key = sequencer_signing_key();
    let kid = receipt_kid_for(SEQUENCER, 1);
    receipt_for_with_key(body, SEQUENCER, seq, entry_id_override, control, &key, &kid)
}

fn decode_pct(s: &str) -> String {
    let mut bytes = s.bytes();
    let mut out = Vec::with_capacity(s.len());
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'%' => {
                let hi = (bytes.next().unwrap() as char).to_digit(16).unwrap();
                let lo = (bytes.next().unwrap() as char).to_digit(16).unwrap();
                ((hi << 4) | lo) as u8
            }
            b'+' => b' ',
            _ => b,
        });
    }
    String::from_utf8(out).unwrap()
}

fn parse_query_map(query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(decode_pct(k), decode_pct(v));
        }
    }
    map
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn extract_account_did(headers: &[(String, String)]) -> Option<String> {
    let auth = find_header(headers, "authorization")?;
    let token = auth.strip_prefix("Bearer ")?;
    if let Some(did) = token.strip_prefix("session:") {
        return Some(did.to_owned());
    }
    if let Some(rest) = token.strip_prefix("service-auth:") {
        if let Some((did, seq)) = rest.rsplit_once(':') {
            if !seq.is_empty() && seq.bytes().all(|b| b.is_ascii_digit()) {
                return Some(did.to_owned());
            }
        }
        return Some(rest.to_owned());
    }
    None
}

fn space_commitment(entries: &[(&SpaceRecordKey, &StoredRecord)]) -> [u8; 32] {
    let mut hash = LtHash::empty();
    for ((_, _, collection, rkey), rec) in entries {
        let cid = rec.cid.parse().unwrap();
        hash.add_record(collection, rkey, &cid);
    }
    hash.commitment()
}

fn negotiate_mac_secret(
    writer: &str,
    accept_sig: Option<&str>,
    profile: MacProfile,
) -> Result<(String, String, [u8; 32]), String> {
    let header = accept_sig.ok_or_else(|| "Accept-Signature missing".to_string())?;
    let (label, share) = parse_accept_signature(header, profile).map_err(|e| e.to_string())?;
    let secret = decapsulate_p256(&p256_key(writer, b"kem"), &share).map_err(|e| e.to_string())?;
    Ok((label, share, secret))
}

fn handle_space_apply(account: &str, body: &Value) -> WireResponse {
    let space = SpaceUri::parse_hedged(body["space"].as_str().unwrap()).unwrap();
    let repo = body["repo"].as_str().unwrap();
    if repo != account {
        return WireResponse::json(403, json!({"error": "NotAuthorized"}));
    }
    let writes = body["writes"].as_array().unwrap();
    WORLD.with(|cell| {
        let mut world = cell.borrow_mut();
        let mut records = world.space_records.clone();
        let rev = tid(world.next_seq());
        let mut results = Vec::with_capacity(writes.len());
        let mut ops = Vec::with_capacity(writes.len());
        for (idx, w) in writes.iter().enumerate() {
            let collection = w["collection"].as_str().unwrap();
            let rkey = w["rkey"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| tid(world.sequence + idx as u64 + 1));
            let uri = space.record_uri(repo, collection, &rkey).unwrap();
            let key = (
                space.raw.clone(),
                repo.to_owned(),
                collection.to_owned(),
                rkey.clone(),
            );
            let current = records.get(&key);
            let prev = current.map(|r| r.cid.clone());
            if w.get("swapRecord")
                .and_then(Value::as_str)
                .is_some_and(|swap| Some(swap) != current.map(|r| r.cid.as_str()))
            {
                return WireResponse::json(400, json!({"error": "InvalidSwap"}));
            }
            let action = w["$type"].as_str().unwrap().rsplit('#').next().unwrap();
            let cid = match action {
                "create" if current.is_some() => {
                    return WireResponse::json(400, json!({"error": "RecordAlreadyExists"}));
                }
                "update" | "delete" if current.is_none() => {
                    return WireResponse::json(400, json!({"error": "RecordNotFound"}));
                }
                "create" | "update" => {
                    let rec = canonical_record(w.get("value").unwrap()).unwrap();
                    let cid = rec.cid.clone();
                    records.insert(key, rec);
                    Some(cid)
                }
                "delete" => {
                    records.remove(&key);
                    None
                }
                other => panic!("unsupported Space write action: {other}"),
            };
            let mut res = json!({"$type": format!("com.atproto.space.applyWrites#{action}Result")});
            if let Some(ref c) = cid {
                res["uri"] = json!(uri);
                res["cid"] = json!(c);
            }
            results.push(res);
            ops.push(json!({
                "collection": collection,
                "rkey": rkey,
                "rev": rev,
                "cid": cid,
                "prev": prev,
            }));
        }
        world.space_records = records;
        world
            .repo_revisions
            .insert((space.raw.clone(), repo.to_owned()), rev);
        world
            .space_ops
            .entry((space.raw, repo.to_owned()))
            .or_default()
            .extend(ops);
        WireResponse::json(200, json!({"results": results}))
    })
}

fn handle_space_read(
    caller_account: Option<&str>,
    nsid: &str,
    params: &BTreeMap<String, String>,
    headers: &SpaceRequestHeaders,
    accept_sig: Option<&str>,
    now: u64,
) -> WireResponse {
    let space = SpaceUri::parse_hedged(params.get("space").unwrap()).unwrap();
    let authority_read = matches!(
        nsid,
        "com.atproto.space.getSpace" | "com.atproto.space.listWriters"
    );
    let writer = if authority_read {
        space.authority.as_str()
    } else {
        params.get("repo").unwrap().as_str()
    };
    assert_eq!(headers.atproto_space_audience, writer);
    let jwt = headers
        .authorization
        .strip_prefix("Atproto-Space-Credential ")
        .expect("Atproto-Space-Credential");
    let claims = complete_sync(verify_space_token(
        SpaceTokenKind::Credential,
        jwt,
        &FixtureKeys,
        now,
    ))
    .expect("verify Space credential");
    let claims_space = SpaceUri::parse_hedged(&claims.sub).unwrap().raw;
    assert_eq!(claims.iss, space.authority);
    assert_eq!(claims_space, space.raw);
    let proof = verify_credential_request(
        &headers.to_header_map().unwrap(),
        claims.cnf_kid.as_deref().unwrap(),
        now,
    )
    .expect("verify Space RFC 9421 PoP");
    assert_eq!(proof.credential_jwt, jwt);
    assert_eq!(proof.audience_did, writer);
    if space.space_type == "blue.catbird.partridge.mailbox"
        && (caller_account.is_some_and(|acct| acct != space.authority)
            || writer != space.authority
            || space.rkey != "self")
    {
        return WireResponse::json(403, json!({"error": "NotAuthorized"}));
    }

    WORLD.with(|cell| {
        let world = cell.borrow();
        let entries: Vec<_> = world
            .space_records
            .iter()
            .filter(|((s, r, _, _), _)| s == &space.raw && r == writer)
            .collect();
        let rev = world
            .repo_revisions
            .get(&(space.raw.clone(), writer.to_owned()))
            .cloned()
            .unwrap_or_else(|| tid(0));
        let commit = space_commitment(&entries);
        let commit_json = json!({
            "space": space.raw,
            "repo": writer,
            "ver": 1,
            "rev": rev,
            "data": { "$bytes": STANDARD.encode(commit) },
        });
        match nsid {
            "com.atproto.space.getRecord" => {
                let collection = params.get("collection").unwrap();
                let rkey = params.get("rkey").unwrap();
                let Some(rec) = world.space_records.get(&(
                    space.raw.clone(),
                    writer.to_owned(),
                    collection.clone(),
                    rkey.clone(),
                )) else {
                    return WireResponse::json(404, json!({"error": "RecordNotFound"}));
                };
                let uri = space.record_uri(writer, collection, rkey).unwrap();
                let (label, share, secret) =
                    negotiate_mac_secret(writer, accept_sig, MacProfile::Record).unwrap();
                let (mac_headers, _) =
                    sign_record_mac(&secret, &share, &label, &uri, &rec.cid).unwrap();
                WireResponse::json(
                    200,
                    json!({
                        "uri": uri,
                        "cid": rec.cid,
                        "value": rec.value,
                    }),
                )
                .with_mac(mac_headers)
            }
            "com.atproto.space.listRecords" => {
                let collection = params.get("collection");
                let reverse = params.get("reverse").map(String::as_str) == Some("true");
                let mut matching: Vec<_> = entries
                    .into_iter()
                    .filter(|((_, _, c, rk), _)| {
                        let path = format!("{c}/{rk}");
                        collection.is_none_or(|w| c == w)
                            && params.get("cursor").is_none_or(|cur| {
                                if reverse {
                                    &path < cur
                                } else {
                                    &path > cur
                                }
                            })
                    })
                    .collect();
                if reverse {
                    matching.reverse();
                }
                let page_limit = params
                    .get("limit")
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(50);
                let more = matching.len() > page_limit;
                matching.truncate(page_limit);
                let cursor = more.then(|| {
                    let ((_, _, c, rk), _) = matching.last().unwrap();
                    format!("{c}/{rk}")
                });
                let records: Vec<_> = matching
                    .into_iter()
                    .map(|((_, _, c, rk), rec)| {
                        let mut item = json!({
                            "collection": c,
                            "rkey": rk,
                            "cid": rec.cid,
                        });
                        if params.get("excludeValues").map(String::as_str) != Some("true") {
                            item["value"] = rec.value.clone();
                        }
                        item
                    })
                    .collect();
                WireResponse::json(200, json!({"records": records, "cursor": cursor}))
            }
            "com.atproto.space.listWriters" => {
                let dids: BTreeSet<_> = world
                    .space_records
                    .keys()
                    .filter(|(s, _, _, _)| s == &space.raw)
                    .map(|(_, d, _, _)| d.clone())
                    .collect();
                let mut inventory = LtHash::empty();
                let mut page = Vec::new();
                for did in dids {
                    let recs: Vec<_> = world
                        .space_records
                        .iter()
                        .filter(|((s, r, _, _), _)| s == &space.raw && r == &did)
                        .collect();
                    let repo_rev = world
                        .repo_revisions
                        .get(&(space.raw.clone(), did.clone()))
                        .cloned()
                        .unwrap_or_else(|| tid(0));
                    let data = space_commitment(&recs);
                    inventory
                        .add_inventory_entry(&did, &repo_rev, &repo_rev, &data)
                        .unwrap();
                    page.push(json!({
                        "$type": "com.atproto.space.defs#repoWrite",
                        "repo": did,
                        "repoRev": repo_rev,
                        "spaceRev": repo_rev,
                        "data": { "$bytes": STANDARD.encode(data) },
                    }));
                }
                let inv_data = inventory.commitment();
                let snap_rev = tid(world.sequence);
                let (label, share, secret) =
                    negotiate_mac_secret(&space.authority, accept_sig, MacProfile::Commit).unwrap();
                let (mac_headers, _) = sign_commit_mac(
                    &secret,
                    &share,
                    &label,
                    &space.raw,
                    &space.authority,
                    &snap_rev,
                    &inv_data,
                )
                .unwrap();
                WireResponse::json(
                    200,
                    json!({
                        "repos": page,
                        "complete": true,
                        "commit": {
                            "space": space.raw,
                            "repo": space.authority,
                            "rev": snap_rev,
                            "ver": 1,
                            "data": { "$bytes": STANDARD.encode(inv_data) },
                        }
                    }),
                )
                .with_mac(mac_headers)
            }
            "com.atproto.space.getSpace" => WireResponse::json(
                200,
                json!({
                    "uri": space.raw,
                    "policy": {
                        "$type": "blue.catbird.partridge.conversationPolicy",
                        "authority": space.authority,
                    }
                }),
            ),
            "com.atproto.space.getLatestCommit"
            | "com.atproto.space.getRepo"
            | "com.atproto.space.listRepoOps" => {
                let (label, share, secret) =
                    negotiate_mac_secret(writer, accept_sig, MacProfile::Commit).unwrap();
                let (mac_headers, _) =
                    sign_commit_mac(&secret, &share, &label, &space.raw, writer, &rev, &commit)
                        .unwrap();
                if nsid == "com.atproto.space.getRepo" {
                    let mut star_entries: Vec<_> = entries
                        .into_iter()
                        .map(|((_, _, c, rk), rec)| StarRecordEntry {
                            path: format!("{c}/{rk}"),
                            record_dagcbor: rec.dagcbor.clone(),
                        })
                        .collect();
                    star_entries.sort_by(|a, b| a.path.cmp(&b.path));
                    let bytes =
                        write_star_repo(&space.raw, writer, &rev, &commit, &star_entries).unwrap();
                    return WireResponse::bytes(200, "application/vnd.dasl.star", bytes)
                        .with_mac(mac_headers);
                }
                if nsid == "com.atproto.space.getLatestCommit" {
                    return WireResponse::json(200, json!({"commit": commit_json}))
                        .with_mac(mac_headers);
                }
                let mut ops = world
                    .space_ops
                    .get(&(space.raw.clone(), writer.to_owned()))
                    .cloned()
                    .unwrap_or_default();
                ops.retain(|op| {
                    params
                        .get("since")
                        .is_none_or(|since| op["rev"].as_str().unwrap() > since.as_str())
                });
                if params.get("excludeValues").map(String::as_str) != Some("true") {
                    for op in &mut ops {
                        if let Some(rec) = world.space_records.get(&(
                            space.raw.clone(),
                            writer.to_owned(),
                            op["collection"].as_str().unwrap().to_owned(),
                            op["rkey"].as_str().unwrap().to_owned(),
                        )) {
                            if op["cid"].as_str() == Some(rec.cid.as_str()) {
                                op["value"] = rec.value.clone();
                            }
                        }
                    }
                }
                WireResponse::json(200, json!({"ops": ops, "commit": commit_json}))
                    .with_mac(mac_headers)
            }
            "com.atproto.space.getBlob" => {
                let cid = params.get("cid").unwrap();
                match world.blobs.get(&(writer.to_owned(), cid.clone())) {
                    Some(bytes) => {
                        WireResponse::bytes(200, "application/octet-stream", bytes.clone())
                    }
                    None => WireResponse::json(404, json!({"error": "BlobNotFound"})),
                }
            }
            other => panic!("unsupported Space read endpoint: {other}"),
        }
    })
}

fn dispatch_fetch(method: String, url: String, headers_json: String, body: Vec<u8>) -> String {
    let headers: Vec<(String, String)> = serde_json::from_str(&headers_json).unwrap();
    let resp = dispatch_fetch_inner(&method, &url, &headers, &body);
    serde_json::to_string(&resp).unwrap()
}

fn dispatch_fetch_inner(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> WireResponse {
    if let Some(did) = url.strip_prefix("https://plc.directory/") {
        let fault = WORLD.with(|cell| {
            cell.borrow()
                .did_doc_fault
                .as_ref()
                .filter(|(fault_did, _)| fault_did == did)
                .map(|(_, kind)| *kind)
        });
        if fault == Some("malformed") {
            return WireResponse::json(200, json!({"id": "did:plc:wrongidentityaaaaaaaa"}));
        }
        let mut doc = build_did_doc(did, "https://pds.catbird.test");
        if fault == Some("missing_atproto") {
            doc["verificationMethod"]
                .as_array_mut()
                .unwrap()
                .retain(|method| method["id"].as_str() != Some(format!("{did}#atproto").as_str()));
        }
        return WireResponse::json(200, doc);
    }
    if url.ends_with("/.well-known/did.json") {
        return WireResponse::json(200, build_did_doc(SEQUENCER, "https://ds.catbird.test"));
    }
    let (origin, rest) = url.split_once("/xrpc/").expect("XRPC path");
    let (nsid, query) = rest.split_once('?').unwrap_or((rest, ""));
    let params = parse_query_map(query);
    let account_opt = extract_account_did(headers);
    let now_secs = (js_sys::Date::now().max(0.0) as u64) / 1000;

    WORLD.with(|cell| {
        let mut w = cell.borrow_mut();
        *w.calls.entry(nsid.to_owned()).or_insert(0) += 1;
    });

    match nsid {
        "com.atproto.server.getServiceAuth" => {
            let did = account_opt.expect("session bearer on getServiceAuth");
            let seq = WORLD.with(|cell| cell.borrow_mut().next_seq());
            WireResponse::json(200, json!({ "token": format!("service-auth:{did}:{seq}") }))
        }
        "com.atproto.identity.resolveDid" => {
            let did = params.get("did").unwrap();
            let endpoint = if did == SEQUENCER {
                "https://ds.catbird.test"
            } else {
                origin
            };
            WireResponse::json(200, json!({ "didDoc": build_did_doc(did, endpoint) }))
        }
        "com.atproto.sync.getLatestCommit"
        | "com.atproto.sync.getRepo"
        | "com.atproto.sync.getBlocks" => {
            if nsid == "com.atproto.sync.getBlocks" && WORLD.with(|c| c.borrow().blocks_unsupported)
            {
                return WireResponse::json(501, json!({"error":"MethodNotImplemented"}));
            }
            let did = params.get("did").unwrap();
            let records = WORLD.with(|cell| {
                let world = cell.borrow();
                if let Some((status, code)) = world.pds_repo_status_for.get(did) {
                    return Err(WireResponse::json(*status, json!({"error": code})));
                }
                let mut rows = Vec::new();
                for (collection, records) in [
                    (labyrinth::records::nsid::MAILBOX_KEYS, &world.mailbox_keys),
                    ("blue.catbird.chat.device", &world.chat_devices),
                    (
                        "blue.catbird.chat.deviceRevocation",
                        &world.chat_device_revocations,
                    ),
                ] {
                    for ((owner, rkey), record) in records {
                        if owner == did {
                            rows.push((format!("{collection}/{rkey}"), record.dagcbor.clone()));
                        }
                    }
                }
                if let Some(declaration) = world.chat_declarations.get(did) {
                    rows.push((
                        "blue.catbird.chat.declaration/self".into(),
                        declaration.dagcbor.clone(),
                    ));
                }
                Ok(rows)
            });
            let records = match records {
                Ok(rows) => rows,
                Err(response) => return response,
            };
            let key = common::pds::repo_proof_key(&p256_key(did, b"sign"));
            let rev = "3lb2zzzzzzzzz";
            let (root, car) = build_repo_proof_car_v1(did, rev, &records, &key).unwrap();
            if nsid == "com.atproto.sync.getLatestCommit" {
                WireResponse::json(200, json!({"cid": root.to_string(), "rev": rev}))
            } else if nsid == "com.atproto.sync.getBlocks" {
                let cid = params.get("cids").unwrap();
                let (_, cid_bytes) = multibase::decode(cid).unwrap();
                let (header_len, rest) = unsigned_varint::decode::usize(&car).unwrap();
                let mut rest = &rest[header_len..];
                while !rest.is_empty() {
                    let (len, data) = unsigned_varint::decode::usize(rest).unwrap();
                    let (block, remaining) = data.split_at(len);
                    if block.starts_with(&cid_bytes) {
                        let header =
                            serde_ipld_dagcbor::to_vec(&json!({"roots":[],"version":1})).unwrap();
                        let mut buffer = unsigned_varint::encode::usize_buffer();
                        let mut one =
                            unsigned_varint::encode::usize(header.len(), &mut buffer).to_vec();
                        one.extend(header);
                        one.extend(unsigned_varint::encode::usize(block.len(), &mut buffer));
                        one.extend(block);
                        return WireResponse::bytes(200, "application/vnd.ipld.car", one);
                    }
                    rest = remaining;
                }
                WireResponse::json(404, json!({"error":"BlockNotFound"}))
            } else {
                WireResponse::bytes(200, "application/vnd.ipld.car", car)
            }
        }
        "com.atproto.sync.getRecord" => {
            let did = params.get("did").unwrap();
            let collection = params.get("collection").unwrap();
            let rkey = params.get("rkey").unwrap();
            let (stored, fault) = WORLD.with(|cell| {
                let w = cell.borrow();
                let fault = w
                    .repo_proof_fault
                    .as_ref()
                    .filter(|(fd, fc, _)| fd == did && fc == collection)
                    .map(|(_, _, k)| *k);
                let rec = if collection == labyrinth::records::nsid::MAILBOX_KEYS {
                    w.mailbox_keys.get(&(did.clone(), rkey.clone())).cloned()
                } else if collection == "blue.catbird.chat.device" {
                    w.chat_devices.get(&(did.clone(), rkey.clone())).cloned()
                } else if collection == "blue.catbird.chat.deviceRevocation" {
                    w.chat_device_revocations
                        .get(&(did.clone(), rkey.clone()))
                        .cloned()
                } else if collection == "blue.catbird.chat.declaration" && rkey == "self" {
                    w.chat_declarations.get(did).cloned()
                } else {
                    None
                };
                (rec, fault)
            });
            if fault == Some("malformed_car") {
                return WireResponse::bytes(200, "application/vnd.ipld.car", vec![0xff; 24]);
            }
            let Some(mut rec) = stored else {
                return WireResponse::json(404, json!({"error": "RecordNotFound"}));
            };
            if fault == Some("tampered_value") {
                let mut mutated = rec.value.clone();
                mutated["createdAt"] = json!("1999-01-01T00:00:00.000Z");
                rec = canonical_record(&mutated).unwrap();
            }
            let signing_did = if fault == Some("wrong_signer") {
                "did:plc:wrongsigner0000000000000"
            } else {
                did.as_str()
            };
            let sk = common::pds::repo_proof_key(&p256_key(signing_did, b"sign"));
            let (_, car) = build_repo_proof_car_v1(
                did,
                "3lb2zzzzzzzzz",
                &[(format!("{collection}/{rkey}"), rec.dagcbor)],
                &sk,
            )
            .unwrap();
            WireResponse::bytes(200, "application/vnd.ipld.car", car)
        }
        "com.atproto.repo.createRecord" => {
            let b: Value = serde_json::from_slice(body).unwrap();
            let repo = b["repo"].as_str().unwrap();
            let collection = b["collection"].as_str().unwrap();
            let rkey = b["rkey"].as_str().unwrap_or("self");
            let val = b.get("record").unwrap();
            let rec = canonical_record(val).unwrap();
            let cid = rec.cid.clone();
            WORLD
                .with(|cell| {
                    let mut w = cell.borrow_mut();
                    let key = (repo.to_owned(), rkey.to_owned());
                    let already_exists = if collection == labyrinth::records::nsid::MAILBOX_KEYS {
                        w.mailbox_keys.contains_key(&key)
                    } else if collection == "blue.catbird.chat.device" {
                        w.chat_devices.contains_key(&key)
                    } else if collection == "blue.catbird.chat.deviceRevocation" {
                        w.chat_device_revocations.contains_key(&key)
                            || w.forged_duplicate_device_revocation.contains_key(&key)
                    } else if collection == "blue.catbird.chat.declaration" {
                        w.chat_declarations.contains_key(repo)
                    } else {
                        false
                    };
                    if already_exists {
                        return Err(WireResponse::json(
                            400,
                            json!({"error": "RecordAlreadyExists", "message": "record already exists"}),
                        ));
                    }
                    match collection {
                        c if c == labyrinth::records::nsid::MAILBOX_KEYS => {
                            w.mailbox_keys.insert(key, rec);
                        }
                        "blue.catbird.chat.device" => {
                            w.chat_devices.insert(key, rec);
                        }
                        "blue.catbird.chat.deviceRevocation" => {
                            w.chat_device_revocations.insert(key, rec);
                        }
                        "blue.catbird.chat.declaration" => {
                            w.chat_declarations.insert(repo.to_owned(), rec);
                        }
                        _ => {}
                    }
                    Ok(())
                })
                .err()
                .unwrap_or_else(|| {
                    WireResponse::json(
                        200,
                        json!({
                            "uri": format!("at://{repo}/{collection}/{rkey}"),
                            "cid": cid,
                        }),
                    )
                })
        }
        "com.atproto.repo.putRecord" => {
            let b: Value = serde_json::from_slice(body).unwrap();
            let repo = b["repo"].as_str().unwrap();
            let collection = b["collection"].as_str().unwrap();
            let rkey = b["rkey"].as_str().unwrap();
            let val = b.get("record").unwrap();
            let rec = canonical_record(val).unwrap();
            let cid = rec.cid.clone();
            WORLD
                .with(|cell| {
                    let mut w = cell.borrow_mut();
                    match collection {
                        c if c == labyrinth::records::nsid::MAILBOX_KEYS => {
                            if rkey != labyrinth::store::pds::SELF_RKEY {
                                return Err(WireResponse::json(
                                    403,
                                    json!({"error": "Forbidden", "message": "mailboxKeys epoch snapshots are create-only"}),
                                ));
                            }
                            let cur = w.mailbox_keys.get(&(repo.to_owned(), rkey.to_owned()));
                            if b.get("swapRecord")
                                .and_then(Value::as_str)
                                .is_some_and(|swap| Some(swap) != cur.map(|r| r.cid.as_str()))
                            {
                                return Err(WireResponse::json(
                                    400,
                                    json!({"error": "InvalidSwap"}),
                                ));
                            }
                            w.mailbox_keys
                                .insert((repo.to_owned(), rkey.to_owned()), rec);
                        }
                        "blue.catbird.chat.device" => {
                            w.chat_devices
                                .insert((repo.to_owned(), rkey.to_owned()), rec);
                        }
                        "blue.catbird.chat.declaration" => {
                            w.chat_declarations.insert(repo.to_owned(), rec);
                        }
                        _ => {}
                    }
                    Ok(())
                })
                .err()
                .unwrap_or_else(|| {
                    WireResponse::json(
                        200,
                        json!({
                            "uri": format!("at://{repo}/{collection}/{rkey}"),
                            "cid": cid,
                        }),
                    )
                })
        }
        "com.atproto.repo.getRecord" => {
            let repo = params.get("repo").unwrap();
            let collection = params.get("collection").unwrap();
            let rkey = params.get("rkey").unwrap();
            WORLD.with(|cell| {
                let w = cell.borrow();
                let found = if collection == labyrinth::records::nsid::MAILBOX_KEYS {
                    w.mailbox_keys.get(&(repo.clone(), rkey.clone()))
                } else if collection == "blue.catbird.chat.device" {
                    w.chat_devices.get(&(repo.clone(), rkey.clone()))
                } else if collection == "blue.catbird.chat.deviceRevocation" {
                    w.forged_duplicate_device_revocation
                        .get(&(repo.clone(), rkey.clone()))
                        .or_else(|| w.chat_device_revocations.get(&(repo.clone(), rkey.clone())))
                } else {
                    None
                };
                match found {
                    Some(rec) => WireResponse::json(
                        200,
                        json!({
                            "uri": format!("at://{repo}/{collection}/{rkey}"),
                            "cid": rec.cid,
                            "value": rec.value,
                        }),
                    ),
                    None => WireResponse::json(404, json!({"error": "RecordNotFound"})),
                }
            })
        }
        "com.atproto.repo.listRecords" => {
            let repo = params.get("repo").unwrap();
            let collection = params.get("collection").unwrap();
            WORLD.with(|cell| {
                let w = cell.borrow();
                if let Some((status, code)) = w.pds_repo_status_for.get(repo) {
                    return WireResponse::json(
                        *status,
                        json!({ "error": code, "message": "mock PDS repo status" }),
                    );
                }
                let mut records = Vec::new();
                if collection == labyrinth::records::nsid::MAILBOX_KEYS {
                    for ((owner, rkey), rec) in &w.mailbox_keys {
                        if owner == repo {
                            records.push(json!({
                                "uri": format!("at://{repo}/{collection}/{rkey}"),
                                "cid": rec.cid,
                                "value": rec.value,
                            }));
                        }
                    }
                } else if collection == "blue.catbird.chat.device" {
                    for ((owner, rkey), rec) in &w.chat_devices {
                        if owner == repo {
                            records.push(json!({
                                "uri": format!("at://{repo}/{collection}/{rkey}"),
                                "cid": rec.cid,
                                "value": rec.value,
                            }));
                        }
                    }
                } else if collection == "blue.catbird.chat.deviceRevocation" {
                    for ((owner, rkey), rec) in &w.chat_device_revocations {
                        if owner == repo {
                            records.push(json!({
                                "uri": format!("at://{repo}/{collection}/{rkey}"),
                                "cid": rec.cid,
                                "value": rec.value,
                            }));
                        }
                    }
                }
                WireResponse::json(200, json!({ "records": records }))
            })
        }
        "com.atproto.repo.deleteRecord" => {
            let b: Value = serde_json::from_slice(body).unwrap();
            let repo = b["repo"].as_str().unwrap();
            let collection = b["collection"].as_str().unwrap();
            let rkey = b["rkey"].as_str().unwrap();
            WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                if collection == labyrinth::records::nsid::MAILBOX_KEYS {
                    w.mailbox_keys.remove(&(repo.to_owned(), rkey.to_owned()));
                } else if collection == "blue.catbird.chat.device" {
                    w.chat_devices.remove(&(repo.to_owned(), rkey.to_owned()));
                }
            });
            WireResponse::json(200, json!({}))
        }
        "com.atproto.repo.uploadBlob" => {
            let account = account_opt.expect("uploadBlob bearer");
            let mut cid_bytes = vec![1, 0x55, 0x12, 0x20];
            cid_bytes.extend_from_slice(&Sha256::digest(body));
            let cid = multibase::encode(multibase::Base::Base32Lower, cid_bytes);
            WORLD.with(|cell| {
                cell.borrow_mut()
                    .blobs
                    .insert((account, cid.clone()), body.to_vec());
            });
            WireResponse::json(
                200,
                json!({
                    "blob": {
                        "$type": "blob",
                        "ref": { "$link": cid },
                        "mimeType": "application/octet-stream",
                        "size": body.len(),
                    }
                }),
            )
        }
        "com.atproto.space.createSpace" => {
            let account = account_opt.expect("createSpace bearer");
            let b: Value = serde_json::from_slice(body).unwrap();
            let space_type = b["spaceType"].as_str().unwrap_or("");
            let skey = b["skey"].as_str().unwrap_or("self");
            let uri = format!("at:space/{account}/{space_type}/{skey}");
            WireResponse::json(200, json!({ "uri": uri }))
        }
        "com.atproto.space.getDelegationToken" => {
            let account = account_opt.expect("delegation bearer");
            let space = SpaceUri::parse_hedged(params.get("space").unwrap()).unwrap();
            let seq = WORLD.with(|c| c.borrow_mut().next_seq());
            let claims = SpaceTokenClaims {
                iss: account.clone(),
                sub: space.raw,
                aud: Some(format!("{}#atproto_pds", space.authority)),
                iat: now_secs,
                exp: now_secs + 60,
                jti: format!("del-{seq}"),
                cnf_kid: None,
            };
            let token = mint_space_token(
                SpaceTokenKind::Delegation,
                &SpaceSigningKey::from_p256_secret(&p256_key(&account, b"sign"), "#atproto"),
                &claims,
            )
            .unwrap();
            WireResponse::json(200, json!({ "token": token }))
        }
        "com.atproto.space.authorizeSpaceSync" | "blue.catbird.chat.relaySpaceCredential" => {
            let account = account_opt.expect("credential bearer");
            let b: Value = serde_json::from_slice(body).unwrap();
            let space = SpaceUri::parse_hedged(b["space"].as_str().unwrap()).unwrap();
            if space.space_type == "blue.catbird.partridge.mailbox"
                && (space.authority != account || space.rkey != "self")
            {
                return WireResponse::json(403, json!({"error": "NotAuthorized"}));
            }
            let relayed = nsid.starts_with("blue.");
            let kid = b[if relayed { "cnfKey" } else { "credentialKey" }]
                .as_str()
                .unwrap();
            decode_p256_did_key(kid).unwrap();
            let del = complete_sync(verify_space_token(
                SpaceTokenKind::Delegation,
                b["delegationToken"].as_str().unwrap(),
                &FixtureKeys,
                now_secs,
            ))
            .unwrap();
            assert_eq!(del.iss, account);
            let seq = WORLD.with(|c| {
                let mut w = c.borrow_mut();
                assert!(w
                    .spent_delegations
                    .insert(format!("{}:{}", del.iss, del.jti)));
                w.next_seq()
            });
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
            WireResponse::json(
                200,
                json!({ "credential": credential, "expiresAt": expires }),
            )
        }
        "blue.catbird.chat.relaySpaceRead" => {
            let account = account_opt.expect("relaySpaceRead bearer");
            let raw_auth =
                find_header(headers, "authorization").expect("relaySpaceRead authorization header");
            let fresh = WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                let inserted = w.used_relay_read_bearers.insert(raw_auth.to_owned());
                if !inserted {
                    w.relay_read_replay_rejects += 1;
                }
                inserted
            });
            if !fresh {
                return WireResponse::json(
                    401,
                    json!({ "error": "InvalidToken", "message": "ENFORCE_JTI replay rejected" }),
                );
            }
            let b: Value = serde_json::from_slice(body).unwrap();
            let inner_nsid = b["nsid"].as_str().unwrap();
            let inner_params = parse_query_map(b["query"].as_str().unwrap_or(""));
            let audience = b["spaceAudience"].as_str().unwrap();
            assert_eq!(b["targetDid"].as_str().unwrap(), audience);
            let space_headers = SpaceRequestHeaders {
                authorization: format!(
                    "Atproto-Space-Credential {}",
                    b["credential"].as_str().unwrap()
                ),
                atproto_space_audience: audience.to_owned(),
                signature_input: b["signatureInput"].as_str().unwrap().to_owned(),
                signature: b["signature"].as_str().unwrap().to_owned(),
            };
            handle_space_read(
                Some(&account),
                inner_nsid,
                &inner_params,
                &space_headers,
                b["acceptSignature"].as_str(),
                now_secs,
            )
        }
        "com.atproto.space.applyWrites" => {
            let account = account_opt.expect("applyWrites bearer");
            if WORLD.with(|cell| cell.borrow().space_apply_fault) {
                return WireResponse::json(
                    500,
                    json!({"error": "InternalServerError", "message": "injected archive failure"}),
                );
            }
            let b: Value = serde_json::from_slice(body).unwrap();
            let writes_epoch = b["writes"].as_array().is_some_and(|writes| {
                writes
                    .iter()
                    .any(|w| w["collection"].as_str() == Some(labyrinth::records::nsid::EPOCH))
            });
            if writes_epoch && WORLD.with(|cell| cell.borrow().epoch_write_fault) {
                return WireResponse::json(
                    500,
                    json!({"error": "InternalServerError", "message": "injected epoch failure"}),
                );
            }
            handle_space_apply(&account, &b)
        }
        "com.atproto.space.deleteRecord" => {
            let account = account_opt.expect("space deleteRecord bearer");
            let b: Value = serde_json::from_slice(body).unwrap();
            let converted = json!({
                "space": b["space"],
                "repo": b["repo"],
                "writes": [{
                    "$type": "com.atproto.space.applyWrites#delete",
                    "collection": b["collection"],
                    "rkey": b["rkey"],
                }]
            });
            handle_space_apply(&account, &converted)
        }
        "com.atproto.space.listSpaces" => {
            let account = account_opt.expect("listSpaces bearer");
            let filter_type = params.get("spaceType").map(String::as_str);
            let filter_did = params.get("spaceDid").map(String::as_str);
            if filter_type.is_none() && filter_did.is_none() {
                return WireResponse::json(
                    401,
                    json!({"error": "Unauthorized", "message": "listSpaces requires spaceType or spaceDid"}),
                );
            }
            WORLD.with(|cell| {
                let w = cell.borrow();
                let spaces: BTreeSet<_> = w
                    .space_records
                    .keys()
                    .filter(|(_, repo, _, _)| repo == &account)
                    .map(|(s, _, _, _)| s.clone())
                    .filter(|uri| {
                        let Ok(parsed) = SpaceUri::parse_hedged(uri) else {
                            return false;
                        };
                        filter_type.is_none_or(|t| parsed.space_type == t)
                            && filter_did.is_none_or(|d| parsed.authority == d)
                    })
                    .collect();
                WireResponse::json(
                    200,
                    json!({
                        "spaces": spaces.into_iter().map(|u| json!({"uri": u})).collect::<Vec<_>>()
                    }),
                )
            })
        }
        _ if nsid.starts_with("com.atproto.space.") && method == "GET" => {
            let space_headers = SpaceRequestHeaders {
                authorization: find_header(headers, "authorization").unwrap().to_owned(),
                atproto_space_audience: find_header(headers, "atproto-space-audience")
                    .unwrap()
                    .to_owned(),
                signature_input: find_header(headers, "signature-input").unwrap().to_owned(),
                signature: find_header(headers, "signature").unwrap().to_owned(),
            };
            let accept_sig = find_header(headers, ACCEPT_SIGNATURE_HEADER);
            handle_space_read(
                account_opt.as_deref(),
                nsid,
                &params,
                &space_headers,
                accept_sig,
                now_secs,
            )
        }
        // --- Labyrinth zero-content mls-ds endpoints ---
        "blue.catbird.partridge.publishEpochHead" => {
            let account = account_opt.expect("publishEpochHead bearer");
            let b: Value = serde_json::from_slice(body).unwrap();
            let head: EpochPublicDef = serde_json::from_value(b["epoch"].clone()).unwrap();
            let parsed_pub = head.to_public().expect("valid EpochPublic");
            let attestor_pk = parsed_pub.attestation.transport_public_key;
            let not_authorized_once = WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                std::mem::take(&mut w.epoch_publish_not_authorized_once)
            });
            if not_authorized_once {
                return WireResponse::json(
                    403,
                    json!({
                        "error": "NotAuthorized",
                        "message": "injected pending epoch publication"
                    }),
                );
            }
            WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                let had_prior = w
                    .epoch_heads
                    .get(&account)
                    .is_some_and(|chain| !chain.is_empty());
                let chain = w.epoch_heads.entry(account.clone()).or_default();
                if chain.iter().all(|e| e.epoch_number != head.epoch_number) {
                    chain.push(head);
                    chain.sort_by_key(|e| e.epoch_number);
                }
                if had_prior {
                    if let Some(devs) = w.ds_devices.get_mut(&account) {
                        for d in devs.iter_mut() {
                            if d.signature_public_key.as_slice() == attestor_pk.as_slice()
                                && d.status == "pending_approval"
                            {
                                d.status = "active".to_owned();
                            }
                        }
                    }
                }
            });
            WireResponse::json(200, json!({}))
        }
        "blue.catbird.partridge.getEpochHead" => {
            let did = params.get("did").unwrap();
            // As mls-ds: the named epoch when `epochNumber` is given, else the latest, with the
            // chain ending at the epoch returned.
            let wanted = params.get("epochNumber").map(|n| n.parse::<u64>().unwrap());
            WORLD.with(|cell| {
                let w = cell.borrow();
                let chain = w
                    .epoch_heads
                    .get(did)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let found = match wanted {
                    Some(n) => chain.iter().position(|e| e.epoch_number == n),
                    None => chain.len().checked_sub(1),
                };
                match found.map(|i| (&chain[i], &chain[..=i])) {
                    Some((epoch, chain)) => WireResponse::json(
                        200,
                        json!({
                            "epoch": epoch,
                            "chain": chain,
                            "floorSeq": 0,
                        }),
                    ),
                    None => {
                        WireResponse::json(404, json!({"error": "EpochNotFound", "message": did}))
                    }
                }
            })
        }
        "blue.catbird.partridge.getMailboxKeysRecord" => {
            let did = params.get("did").unwrap();
            let rkey = params.get("rkey").unwrap();
            WORLD.with(|cell| {
                let w = cell.borrow();
                match w.mailbox_keys.get(&(did.clone(), rkey.clone())) {
                    Some(rec) => WireResponse::json(
                        200,
                        json!({
                            "uri": format!("at://{did}/{}/{rkey}", labyrinth::records::nsid::MAILBOX_KEYS),
                            "cid": rec.cid,
                            "value": rec.value,
                        }),
                    ),
                    None => WireResponse::json(404, json!({"error": "RecordNotFound"})),
                }
            })
        }
        "blue.catbird.partridge.getChatDeviceKeys" => {
            let did = params.get("did").unwrap();
            WORLD.with(|cell| {
                let w = cell.borrow();
                let items: Vec<_> = w
                    .ds_devices
                    .get(did)
                    .into_iter()
                    .flatten()
                    .map(|d| {
                        let mut item = json!({
                            "keyId": d.key_id,
                            "signingPublicKey": { "$bytes": d.signature_public_key_b64 },
                        });
                        if let Some(rev) = &d.revoked_at {
                            item["revokedAt"] = json!(rev);
                        }
                        item
                    })
                    .collect();
                WireResponse::json(200, json!({ "items": items }))
            })
        }
        "blue.catbird.partridge.getMemberDevices" => {
            let did = params.get("did").unwrap();
            WORLD.with(|cell| {
                let w = cell.borrow();
                let items: Vec<_> = w
                    .ds_devices
                    .get(did)
                    .into_iter()
                    .flatten()
                    .filter(|d| d.status != "pending_approval")
                    .map(|d| {
                        json!({
                            "signingPublicKey": { "$bytes": d.signature_public_key_b64 },
                            "joinedSeq": d.joined_seq,
                            "removedSeq": d.removed_seq,
                        })
                    })
                    .collect();
                WireResponse::json(200, json!({ "items": items }))
            })
        }
        "blue.catbird.partridge.getRecoveryShareCapabilities" => WireResponse::json(
            200,
            json!({
                "supported": true,
                "version": labyrinth_protocol::recovery_transit::RECOVERY_SHARE_TRANSIT_PROTOCOL_VERSION,
                "hpkeSuite": labyrinth_protocol::recovery_transit::RECOVERY_SHARE_PQ_SUITE,
                "keyId": "wave2-recovery-share-key-1",
            }),
        ),
        "blue.catbird.partridge.putRecoveryShare" => {
            let account = account_opt.expect("putRecoveryShare bearer").to_owned();
            let input: Value = serde_json::from_slice(body).unwrap();
            let vid: [u8; 16] = catbird_mls::client::chat_wire::json_bytes(&input["vdeviceId"])
                .unwrap()
                .try_into()
                .unwrap();
            let share: [u8; 32] = catbird_mls::client::chat_wire::json_bytes(&input["share"])
                .unwrap()
                .try_into()
                .unwrap();
            let verifier: [u8; 32] =
                catbird_mls::client::chat_wire::json_bytes(&input["fetchVerifier"])
                    .unwrap()
                    .try_into()
                    .unwrap();
            WORLD.with(|cell| {
                cell.borrow_mut()
                    .recovery_shares
                    .insert((account, vid), (share, verifier));
            });
            WireResponse::json(200, json!({ "vdeviceId": input["vdeviceId"] }))
        }
        "blue.catbird.partridge.getRecoveryShare" => {
            let account = account_opt.expect("getRecoveryShare bearer").to_owned();
            let input: Value = serde_json::from_slice(body).unwrap();
            let vid: [u8; 16] = catbird_mls::client::chat_wire::json_bytes(&input["vdeviceId"])
                .unwrap()
                .try_into()
                .unwrap();
            let token: [u8; 32] = catbird_mls::client::chat_wire::json_bytes(&input["fetchToken"])
                .unwrap()
                .try_into()
                .unwrap();
            let pk: [u8; labyrinth_protocol::limits::RECOVERY_SHARE_RECIPIENT_PUBKEY_LEN] =
                catbird_mls::client::chat_wire::json_bytes(&input["recipientPublicKey"])
                    .unwrap()
                    .try_into()
                    .unwrap();
            let expected = labyrinth::recovery_share::fetch_verifier(&account, &vid, &token);
            let stored = WORLD.with(|cell| {
                cell.borrow()
                    .recovery_shares
                    .get(&(account.clone(), vid))
                    .copied()
            });
            match stored {
                Some((share, verifier)) if verifier == expected => {
                    let (enc, sealed) = labyrinth_protocol::recovery_transit::seal_recovery_share(
                        &account, &vid, &pk, &share,
                    )
                    .unwrap();
                    WireResponse::json(
                        200,
                        json!({
                            "vdeviceId": { "$bytes": base64::engine::general_purpose::STANDARD_NO_PAD.encode(vid) },
                            "enc": { "$bytes": base64::engine::general_purpose::STANDARD_NO_PAD.encode(enc) },
                            "sealedShare": { "$bytes": base64::engine::general_purpose::STANDARD_NO_PAD.encode(sealed) },
                        }),
                    )
                }
                _ => WireResponse::json(400, json!({"error": "RecoveryShareUnavailable"})),
            }
        }
        "blue.catbird.partridge.deleteRecoveryShare" => {
            let account = account_opt.expect("deleteRecoveryShare bearer").to_owned();
            let input: Value = serde_json::from_slice(body).unwrap();
            if let Ok(bytes) = catbird_mls::client::chat_wire::json_bytes(&input["vdeviceId"]) {
                if let Ok(vid) = <[u8; 16]>::try_from(bytes) {
                    WORLD.with(|cell| {
                        cell.borrow_mut().recovery_shares.remove(&(account, vid));
                    });
                }
            }
            WireResponse::json(200, json!({"vdeviceId": input["vdeviceId"]}))
        }
        "blue.catbird.partridge.purgeMailbox" => WireResponse::json(200, json!({})),
        "blue.catbird.partridge.deleteAccountData" => {
            let account = account_opt.expect("deleteAccountData bearer");
            let fault = WORLD.with(|cell| cell.borrow().delete_account_fault);
            if fault {
                return WireResponse::json(
                    500,
                    json!({"error": "InternalServerError", "message": "injected D-3 remote failure"}),
                );
            }
            let decode_hdr = |name: &str| {
                headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .and_then(|(_, v)| {
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(v)
                            .ok()
                    })
                    .unwrap_or_default()
            };
            let key_proof = decode_hdr(catbird_mls::labyrinth::write_auth::KEY_PROOF_HEADER);
            let rev_proof = decode_hdr(catbird_mls::labyrinth::write_auth::REVOCATION_PROOF_HEADER);
            WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                w.deleted_accounts.insert(account.clone());
                w.deleted_account_proofs
                    .insert(account.clone(), (key_proof, rev_proof));
                w.epoch_heads.remove(&account);
                w.ds_devices.remove(&account);
            });
            WireResponse::json(200, json!({}))
        }
        // --- Chat mls-ds endpoints ---
        "blue.catbird.chat.getOwnDevices" => {
            let account = account_opt.expect("getOwnDevices bearer");
            let caller_dev = params.get("actorDeviceId").cloned().unwrap_or_default();
            let fault_once = WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                std::mem::take(&mut w.get_own_devices_fault_once)
            });
            if fault_once {
                return WireResponse::json(
                    503,
                    json!({
                        "error": "ServiceUnavailable",
                        "message": "injected activation refresh failure"
                    }),
                );
            }
            WORLD.with(|cell| {
                let w = cell.borrow();
                let items: Vec<_> = w
                    .ds_devices
                    .get(&account)
                    .into_iter()
                    .flatten()
                    .filter(|d| !w.omit_from_get_own_devices.contains(&d.device_id))
                    .map(|d| {
                        let mut device_json = json!({
                            "deviceId": d.device_id,
                            "keyId": d.key_id,
                            "authGeneration": d.auth_generation,
                            "status": d.status,
                            "verificationTier": "verified",
                            "availablePackageCount": d.key_packages.len(),
                            "reservedPackageCount": 0,
                            "createdAt": "2026-11-14T00:00:00.000Z",
                            "updatedAt": "2026-11-14T00:00:00.000Z",
                            "isCurrentDevice": d.device_id == caller_dev,
                        });
                        if !d.signature_public_key_b64.is_empty() {
                            device_json["signaturePublicKey"] =
                                json!({ "$bytes": d.signature_public_key_b64 });
                        }
                        let mut item = json!({ "device": device_json });
                        if d.device_id == caller_dev && d.dr_revision > 0 {
                            item["directRequestKeyPool"] = json!({
                                "enabled": true,
                                "revision": d.dr_revision,
                                "usableCount": 8,
                                "reservedCount": 0,
                                "asOf": "2026-11-14T00:00:00.000Z",
                                "usableUntil": "2026-12-20T00:00:00.000Z",
                            });
                        }
                        item
                    })
                    .collect();
                WireResponse::json(
                    200,
                    json!({
                        "items": items,
                        "hasMore": false,
                        "snapshotExpiresAt": "2026-11-14T00:10:00.000Z",
                    }),
                )
            })
        }
        "blue.catbird.chat.enrollDevice" => {
            let account = account_opt.expect("enrollDevice bearer");
            let wire: Value = serde_json::from_slice(body).unwrap();
            let b = &wire["signedRequest"]["body"];
            let dev_id = b["deviceId"].as_str().unwrap().to_owned();
            let key_id = b["keyId"].as_str().unwrap().to_owned();
            let pk_bytes = chat_wire::json_bytes(&b["signaturePublicKey"]).unwrap();
            let pk_b64 = STANDARD.encode(&pk_bytes);
            let kps = b["keyPackages"].as_array().cloned().unwrap_or_default();
            WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                let list = w.ds_devices.entry(account).or_default();
                if list.iter().any(|d| d.device_id == dev_id) {
                    return WireResponse::json(
                        400,
                        json!({"error": "DeviceAlreadyExists", "message": "DeviceAlreadyExists"}),
                    );
                }
                let has_active = list.iter().any(|d| d.status == "active");
                let status = if has_active {
                    "pending_approval"
                } else {
                    "active"
                };
                list.push(EnrolledDevice {
                    device_id: dev_id.clone(),
                    key_id: key_id.clone(),
                    signature_public_key_b64: pk_b64.clone(),
                    signature_public_key: pk_bytes,
                    auth_generation: 1,
                    status: status.to_owned(),
                    dr_revision: 0,
                    key_packages: kps.clone(),
                    joined_seq: 1,
                    removed_seq: None,
                    revoked_at: None,
                });
                WireResponse::json(
                    200,
                    json!({
                        "device": {
                            "deviceId": dev_id,
                            "keyId": key_id,
                            "signaturePublicKey": { "$bytes": pk_b64 },
                            "authGeneration": 1,
                            "status": status,
                            "availablePackageCount": kps.len(),
                            "reservedPackageCount": 0,
                            "createdAt": "2026-11-14T00:00:00.000Z",
                            "updatedAt": "2026-11-14T00:00:00.000Z",
                        }
                    }),
                )
            })
        }
        "blue.catbird.chat.publishDirectRequestKeys" => {
            let account = account_opt.expect("publishDirectRequestKeys bearer");
            let wire: Value = serde_json::from_slice(body).unwrap();
            let b = &wire["signedRequest"]["body"];
            let actor_dev = b["actorDeviceId"].as_str().unwrap().to_owned();
            let rev = b["revision"].as_u64().unwrap() as u32;
            WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                *w.device_calls
                    .entry((nsid.to_owned(), actor_dev.clone()))
                    .or_insert(0) += 1;
                let dev = w
                    .ds_devices
                    .get_mut(&account)
                    .and_then(|l| l.iter_mut().find(|d| d.device_id == actor_dev))
                    .expect("enrolled device");
                if dev.status == "pending_approval" {
                    return WireResponse::json(
                        400,
                        json!({"error": "PreparationConflict", "message": "device is pending_approval"}),
                    );
                }
                dev.dr_revision = rev;
                WireResponse::json(200, json!({"revision": rev, "enabled": true}))
            })
        }
        "blue.catbird.chat.replenishKeyPackages" => {
            let account = account_opt.expect("replenishKeyPackages bearer");
            let wire: Value = serde_json::from_slice(body).unwrap();
            let b = &wire["signedRequest"]["body"];
            let actor_dev = b["actorDeviceId"].as_str().unwrap().to_owned();
            let kps = b["keyPackages"].as_array().cloned().unwrap_or_default();
            WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                *w.device_calls
                    .entry((nsid.to_owned(), actor_dev.clone()))
                    .or_insert(0) += 1;
                let dev = w
                    .ds_devices
                    .get_mut(&account)
                    .and_then(|l| l.iter_mut().find(|d| d.device_id == actor_dev))
                    .expect("enrolled device");
                if dev.status == "pending_approval" {
                    return WireResponse::json(
                        403,
                        json!({"error": "NotAuthorized", "message": "device is pending_approval"}),
                    );
                }
                let accepted = kps.len();
                dev.key_packages.extend(kps);
                WireResponse::json(200, json!({"acceptedCount": accepted}))
            })
        }
        "blue.catbird.chat.approveDevice" => {
            let account = account_opt.expect("approveDevice bearer");
            let wire: Value = serde_json::from_slice(body).unwrap();
            let b = &wire["signedRequest"]["body"];
            assert_eq!(
                b["signatureDomain"].as_str(),
                Some("CATBIRD-CHAT-DEVICE-APPROVE\0")
            );
            let actor_dev = b["actorDeviceId"].as_str().unwrap();
            let target_dev = b["targetDeviceId"].as_str().unwrap();
            let target_pk = chat_wire::json_bytes(&b["targetSignaturePublicKey"]).unwrap();
            WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                let list = w.ds_devices.get_mut(&account).expect("account devices");
                let actor = list
                    .iter()
                    .find(|d| d.device_id == actor_dev)
                    .expect("actor device");
                assert_eq!(actor.status, "active", "approver must be active");
                let target = list
                    .iter_mut()
                    .find(|d| d.device_id == target_dev)
                    .expect("target device");
                assert_eq!(target.signature_public_key, target_pk);
                target.status = "active".to_owned();
                WireResponse::json(
                    200,
                    json!({
                        "device": {
                            "deviceId": target.device_id,
                            "keyId": target.key_id,
                            "signaturePublicKey": { "$bytes": target.signature_public_key_b64 },
                            "authGeneration": target.auth_generation,
                            "status": "active",
                        }
                    }),
                )
            })
        }
        "blue.catbird.chat.revokeDevice" => {
            let account = account_opt.expect("revokeDevice bearer");
            let wire: Value = serde_json::from_slice(body).unwrap();
            let b = &wire["signedRequest"]["body"];
            assert_eq!(
                b["signatureDomain"].as_str(),
                Some("CATBIRD-CHAT-DEVICE-REVOKE\0")
            );
            let target_dev = b["targetDeviceId"].as_str().unwrap();
            WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                let list = w.ds_devices.get_mut(&account).expect("account devices");
                let target = list
                    .iter_mut()
                    .find(|d| d.device_id == target_dev)
                    .expect("target device");
                target.status = "revoked".to_owned();
                target.revoked_at = Some("2026-11-14T00:05:00.000Z".into());
                target.removed_seq = Some(99);
            });
            WireResponse::json(200, json!({}))
        }
        "blue.catbird.chat.createConversation" => {
            let wire: Value = serde_json::from_slice(body).unwrap();
            let submitted = &wire["signedRequest"];
            let b = &submitted["body"];
            let cid = b["conversationId"].as_str().unwrap().to_owned();
            let next_coords = b["next"].clone();
            let participants = b["manifest"]["participants"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let actor_did = b["actorDid"].as_str().unwrap();
            let actor_dev = b["actorDeviceId"].as_str().unwrap();
            let entry = json!({
                "$type": "blue.catbird.chat.defs#creationEntry",
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": 1,
                "signedRequest": submitted,
                "receivedAt": b["signedAt"],
                "sequencerReceipt": mint_i13_receipt(b, 1, b["transitionId"].as_str(), true),
            });
            WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                w.convo_seq.insert(cid.clone(), 1);
                w.convo_entries.insert(cid.clone(), vec![entry.clone()]);
                w.convo_states.insert(
                    cid.clone(),
                    ConversationFixtureState {
                        kind: b["conversationKind"].as_str().unwrap_or("group").to_owned(),
                        coordinates: next_coords.clone(),
                        participants,
                        leaves: vec![json!({
                            "userDid": actor_did,
                            "deviceId": actor_dev,
                        })],
                        pending_leave_requests: Vec::new(),
                        account_deletions: Vec::new(),
                    },
                );
            });
            WireResponse::json(
                200,
                json!({
                    "result": {
                        "$type": "blue.catbird.chat.defs#conversationCreatedResult",
                        "coordinates": next_coords,
                        "entry": entry,
                    }
                }),
            )
        }
        "blue.catbird.chat.sendMessage" => {
            let wire: Value = serde_json::from_slice(body).unwrap();
            let submitted = &wire["signedRequest"];
            let b = &submitted["body"];
            let cid = b["prior"]["conversationId"].as_str().unwrap().to_owned();
            let seq = WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                let s = w.convo_seq.entry(cid.clone()).or_insert(1);
                *s += 1;
                *s
            });
            let receipt = mint_i13_receipt(b, seq, None, false);
            let entry = json!({
                "$type": "blue.catbird.chat.defs#applicationEntry",
                "entryId": b["messageId"],
                "conversationId": cid,
                "seq": seq,
                "signedRequest": submitted,
                "sequencerReceipt": receipt,
                "receivedAt": "2026-11-14T00:01:00.000Z",
            });
            WORLD.with(|cell| {
                cell.borrow_mut()
                    .convo_entries
                    .entry(cid)
                    .or_default()
                    .push(entry.clone());
            });
            WireResponse::json(200, json!({ "entry": entry }))
        }
        "blue.catbird.chat.acknowledgeEntries" => {
            let ack: Value = serde_json::from_slice(body).unwrap();
            WORLD.with(|c| {
                c.borrow_mut().acknowledgements.insert(
                    ack["conversationId"].as_str().unwrap().to_owned(),
                    ack["upToSeq"].as_i64().unwrap(),
                )
            });
            WireResponse::json(
                200,
                json!({"acknowledgedSeq": ack["upToSeq"], "prunedCount": 0}),
            )
        }
        "blue.catbird.chat.getEntries" => {
            let cid = params.get("conversationId").unwrap();
            let after: i64 = params["afterSeq"].parse().unwrap();
            let limit: usize = params["limit"].parse().unwrap();
            WORLD.with(|cell| {
                let world = cell.borrow();
                let mut entries = world
                    .convo_entries
                    .get(cid)
                    .into_iter()
                    .flatten()
                    .filter(|entry| entry["seq"].as_i64().is_some_and(|seq| seq > after));
                let page: Vec<_> = entries.by_ref().take(limit).collect();
                WireResponse::json(
                    200,
                    json!({"entries": page, "hasMore": entries.next().is_some()}),
                )
            })
        }
        "blue.catbird.chat.getConversationState" => {
            let cid = params.get("conversationId").unwrap();
            WORLD.with(|cell| {
                let w = cell.borrow();
                let Some(st) = w.convo_states.get(cid) else {
                    return WireResponse::json(
                        404,
                        json!({"error": "ConversationNotFound", "message": cid}),
                    );
                };
                let after = params
                    .get("deletionsAfter")
                    .and_then(|raw| raw.parse::<i64>().ok())
                    .unwrap_or(0);
                let mut rows = st
                    .account_deletions
                    .iter()
                    .filter(|v| v["seq"].as_i64().is_some_and(|seq| seq > after));
                let page: Vec<_> = rows.by_ref().take(100).collect();
                let more = rows.next().is_some();
                let mut result = json!({
                    "sequencerDid": SEQUENCER,
                    "state": {
                        "conversationId": cid,
                        "sequencerDid": SEQUENCER,
                        "conversationKind": st.kind,
                        "coordinates": st.coordinates,
                        "participants": st.participants,
                        "leaves": st.leaves,
                    },
                    "accountDeletions": page,
                    "pendingLeaveRequests": st.pending_leave_requests,
                    "pendingLeafRecoveryRequests": [],
                });
                if more {
                    result["deletionsCursor"] = page.last().unwrap()["seq"].clone();
                }
                WireResponse::json(200, result)
            })
        }
        "blue.catbird.chat.closeConversation" => {
            let wire: Value = serde_json::from_slice(body).unwrap();
            let submitted = &wire["signedRequest"];
            let b = &submitted["body"];
            let cid = b["retired"]["conversationId"].as_str().unwrap().to_owned();
            let seq = WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                let next = {
                    let s = w.convo_seq.entry(cid.clone()).or_insert(1);
                    *s += 1;
                    *s
                };
                if let Some(st) = w.convo_states.get_mut(&cid) {
                    st.coordinates = b["retired"].clone();
                }
                next
            });
            let tombstone = json!({
                "conversationId": cid,
                "conversationKind": b["conversationKind"],
                "retired": b["retired"],
                "closedByDid": b["actorDid"],
                "closedByDeviceId": b["actorDeviceId"],
                "terminalSeq": seq,
                "closedAt": b["signedAt"],
            });
            let mut entry = json!({
                "$type": "blue.catbird.chat.defs#conversationCloseEntry",
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": seq,
                "signedRequest": submitted,
                "tombstone": tombstone,
                "receivedAt": b["signedAt"],
            });
            entry["sequencerReceipt"] = mint_i13_receipt(b, seq, b["transitionId"].as_str(), true);
            WireResponse::json(
                200,
                json!({
                    "result": {
                        "$type": "blue.catbird.chat.defs#conversationClosedResult",
                        "coordinates": b["retired"],
                        "tombstone": tombstone,
                        "entry": entry,
                    }
                }),
            )
        }
        "blue.catbird.chat.requestLeave" => {
            let wire: Value = serde_json::from_slice(body).unwrap();
            let submitted = &wire["signedRequest"];
            let b = &submitted["body"];
            let body_type = b["$type"].as_str().unwrap();
            let fault = WORLD.with(|cell| cell.borrow().request_leave_fault);
            if body_type == "blue.catbird.chat.defs#zeroLeafLeaveBody" {
                let cid = b["next"]["conversationId"].as_str().unwrap().to_owned();
                let seq = WORLD.with(|cell| {
                    let mut w = cell.borrow_mut();
                    let next = {
                        let s = w.convo_seq.entry(cid.clone()).or_insert(1);
                        *s += 1;
                        *s
                    };
                    if let Some(st) = w.convo_states.get_mut(&cid) {
                        st.coordinates = b["next"].clone();
                    }
                    next
                });
                let mut signed_req = submitted.clone();
                if fault == Some("mismatched_entry") {
                    signed_req["body"]["signedAt"] = json!("1999-01-01T00:00:00.000Z");
                }
                let mut entry = json!({
                    "$type": "blue.catbird.chat.defs#zeroLeafLeaveEntry",
                    "entryId": b["transitionId"],
                    "conversationId": cid,
                    "seq": seq,
                    "signedRequest": signed_req,
                    "receivedAt": b["signedAt"],
                });
                if fault != Some("missing_receipt") {
                    entry["sequencerReceipt"] =
                        mint_i13_receipt(b, seq, b["transitionId"].as_str(), true);
                }
                let mut coords = b["next"].clone();
                if fault == Some("mismatched_prior") {
                    coords["stateVersion"] = json!(999);
                }
                let mut result = json!({
                    "$type": "blue.catbird.chat.defs#zeroLeafLeaveResult",
                    "coordinates": coords,
                });
                if fault != Some("missing_entry") {
                    result["entry"] = entry;
                }
                return WireResponse::json(200, json!({ "result": result }));
            }
            assert_eq!(body_type, "blue.catbird.chat.defs#leaveRequestBody");
            let cid = b["prior"]["conversationId"].as_str().unwrap().to_owned();
            let req_id = b["leaveRequestId"].as_str().unwrap().to_owned();
            let seq = WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                let s = w.convo_seq.entry(cid.clone()).or_insert(1);
                *s += 1;
                *s
            });
            let mut prior = b["prior"].clone();
            if fault == Some("mismatched_prior") {
                prior["stateVersion"] = json!(999);
            }
            let leave_view = json!({
                "leaveRequestId": req_id,
                "requesterDid": b["actorDid"],
                "requesterDeviceId": b["actorDeviceId"],
                "status": "pending",
                "prior": prior,
                "requestedAt": b["signedAt"],
                "expiresAt": "2099-01-01T00:00:00.000Z",
            });
            let mut signed_req = submitted.clone();
            if fault == Some("mismatched_entry") {
                signed_req["body"]["signedAt"] = json!("1999-01-01T00:00:00.000Z");
            }
            let mut entry = json!({
                "$type": "blue.catbird.chat.defs#leaveRequestEntry",
                "entryId": req_id,
                "conversationId": cid,
                "seq": seq,
                "signedRequest": signed_req,
                "receivedAt": b["signedAt"],
            });
            if fault != Some("missing_receipt") {
                entry["sequencerReceipt"] = mint_i13_receipt(b, seq, Some(&req_id), true);
            }
            WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                if let Some(st) = w.convo_states.get_mut(&cid) {
                    st.pending_leave_requests.push(leave_view.clone());
                }
                if fault.is_none() {
                    w.convo_entries
                        .entry(cid.clone())
                        .or_default()
                        .push(entry.clone());
                }
            });
            let mut result = json!({
                "$type": "blue.catbird.chat.defs#durableLeaveRequestResult",
                "leaveRequest": leave_view,
            });
            if fault != Some("missing_entry") {
                result["entry"] = entry;
            }
            WireResponse::json(200, json!({ "result": result }))
        }
        "blue.catbird.chat.submitTransition" => {
            let wire: Value = serde_json::from_slice(body).unwrap();
            let submitted = &wire["signedRequest"];
            let b = &submitted["body"];
            let cid = b["next"]["conversationId"].as_str().unwrap().to_owned();
            let body_variant = b["$type"].as_str().unwrap().rsplit('#').next().unwrap();
            let entry_variant = match body_variant {
                "leaveCommitFulfillmentBody" => "leaveCommitFulfillmentEntry",
                "commitTransitionBody" => "commitEntry",
                "metadataTransitionBody" => "metadataEntry",
                other => panic!("unexpected transition variant: {other}"),
            };
            let seq = WORLD.with(|cell| {
                let mut w = cell.borrow_mut();
                let next = {
                    let s = w.convo_seq.entry(cid.clone()).or_insert(1);
                    *s += 1;
                    *s
                };
                if let Some(st) = w.convo_states.get_mut(&cid) {
                    st.coordinates = b["next"].clone();
                    if let Some(leave_id) = b.get("leaveRequestId").and_then(Value::as_str) {
                        st.pending_leave_requests
                            .retain(|r| r["leaveRequestId"].as_str() != Some(leave_id));
                    }
                }
                next
            });
            let entry = json!({
                "$type": format!("blue.catbird.chat.defs#{entry_variant}"),
                "entryId": b["transitionId"],
                "conversationId": cid,
                "seq": seq,
                "signedRequest": submitted,
                "receivedAt": b["signedAt"],
                "sequencerReceipt": mint_i13_receipt(b, seq, b["transitionId"].as_str(), true),
            });
            WireResponse::json(
                200,
                json!({
                    "coordinates": b["next"],
                    "entry": entry,
                    "welcomes": [],
                }),
            )
        }
        "blue.catbird.chat.getConversations" | "blue.catbird.chat.getPendingWelcomes" => {
            WireResponse::json(200, json!({ "items": [], "hasMore": false }))
        }
        "blue.catbird.chat.requestLeafRecovery" => WireResponse::json(
            400,
            json!({ "error": "LeafRecoveryAlreadyOpen", "message": "already open" }),
        ),
        other => panic!("unexpected XRPC in Wave-2 WASM test fixture: {method} {other} ({url})"),
    }
}

fn install_fixture() -> RestoreFetch {
    let guard = RestoreFetch::capture();
    WORLD.with(|cell| *cell.borrow_mut() = Wave2World::default());
    let cb = Closure::<dyn Fn(String, String, String, Vec<u8>) -> String>::new(dispatch_fetch);
    installWave2Fetch(cb.as_ref().unchecked_ref());
    cb.forget();
    guard
}

async fn open_client(did: &str, device_id: &str) -> WasmMlsClient {
    let db_path = db_path_for(did, device_id);
    open_client_with_db_path(
        did,
        device_id,
        SEQUENCER,
        common::DEFAULT_DS_URL,
        common::DEFAULT_PDS_URL,
        &format!("session:{did}"),
        &db_path,
    )
    .await
}

async fn enroll(client: &WasmMlsClient) -> EnrollmentReceipt {
    let val = enroll_client(client).await;
    serde_wasm_bindgen::from_value(val).unwrap()
}

fn device_call_count(nsid: &str, device_id: &str) -> u32 {
    WORLD.with(|c| {
        c.borrow()
            .device_calls
            .get(&(nsid.to_owned(), device_id.to_owned()))
            .copied()
            .unwrap_or(0)
    })
}
fn call_count(nsid: &str) -> u32 {
    WORLD.with(|cell| cell.borrow().calls.get(nsid).copied().unwrap_or(0))
}

fn set_declared_home(did: &str, home_ds_did: &str) {
    WORLD.with(|cell| {
        let mut world = cell.borrow_mut();
        let mut value = world
            .chat_declarations
            .get(did)
            .expect("chat declaration")
            .value
            .clone();
        value["deliveryService"] = json!(home_ds_did);
        world
            .chat_declarations
            .insert(did.to_owned(), canonical_record(&value).unwrap());
    });
}

fn seed_fake_v3_bundle(did: &str, code: &RecoveryCode) {
    let vdevice_id = code.vdevice_id(did);
    WORLD.with(|cell| {
        let mut world = cell.borrow_mut();
        let (existing_key, existing) = world
            .space_records
            .iter()
            .find(|((_, repo, collection, _), _)| {
                repo == did && collection == labyrinth::records::nsid::VIRTUAL_DEVICE
            })
            .map(|(key, record)| (key.clone(), record.clone()))
            .expect("existing virtual-device bundle");
        let mut value = existing.value;
        value["vdeviceId"] = json!({"$bytes": STANDARD.encode(vdevice_id)});
        value
            .as_object_mut()
            .expect("virtual-device object")
            .remove("metadataSig");
        let record = canonical_record(&value).unwrap();
        let rkey = hex::encode(vdevice_id);
        let key = (
            existing_key.0.clone(),
            did.to_owned(),
            labyrinth::records::nsid::VIRTUAL_DEVICE.to_owned(),
            rkey.clone(),
        );
        let rev = tid(world.next_seq());
        world.space_records.insert(key, record.clone());
        world
            .repo_revisions
            .insert((existing_key.0.clone(), did.to_owned()), rev.clone());
        world
            .space_ops
            .entry((existing_key.0, did.to_owned()))
            .or_default()
            .push(json!({
                "collection": labyrinth::records::nsid::VIRTUAL_DEVICE,
                "rkey": rkey,
                "rev": rev,
                "cid": record.cid,
                "prev": null,
            }));
    });
}

/// `#87`/`#89` `pending_approval` 2nd-device enrollment seam + `D-1` CARv1 `repo_proof` tamper
/// rejection + sibling `approveDevice` + post-approval promotion + `listDevices` + `revokeDevice`.
#[wasm_bindgen_test]
async fn pending_approval_second_device_car_v1_approval_and_device_revocation() {
    let _fx = install_fixture();
    let did = make_did("wave2pendingdev");
    let dev1_id = "00000000-0000-4000-8000-000000000101";
    let dev2_id = "00000000-0000-4000-8000-000000000102";

    // 1. Primary device enrolls active, publishes DR keys + KPs, and initializes live Labyrinth.
    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    assert!(!dev1.is_device_pending_approval().unwrap());
    assert_eq!(
        device_call_count("blue.catbird.chat.publishDirectRequestKeys", dev1_id),
        1
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.replenishKeyPackages", dev1_id),
        1
    );
    let lab_st: LabyrinthBackupStatus =
        serde_wasm_bindgen::from_value(dev1.enable_labyrinth_live().await.unwrap()).unwrap();
    assert_eq!(lab_st.epoch_seq, 0);

    // 2. Second browser device enrolls -> `mls-ds` returns `status: "pending_approval"`.
    let mut dev2 = open_client(&did, dev2_id).await;
    let _ = enroll(&dev2).await;
    assert!(
        dev2.is_device_pending_approval().unwrap(),
        "2nd device must enter pending_approval"
    );

    // 2b. Until a recovery custodian is pinned, an unproven home-service route fails the revoke
    //     before the DS mutation.
    let revoke_calls_before = call_count("blue.catbird.chat.revokeDevice");
    set_declared_home(&did, "did:web:other.catbird.test");
    let pin_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .revoke_device(dev2_id.into())
            .await
            .expect_err("unproven recovery-share home must fail before DS revocation"),
    );
    assert!(pin_err.contains("configured service"), "{pin_err}");
    assert_eq!(
        call_count("blue.catbird.chat.revokeDevice"),
        revoke_calls_before
    );
    assert!(WORLD.with(|cell| {
        cell.borrow().ds_devices[&did]
            .iter()
            .any(|device| device.device_id == dev2_id && device.status == "pending_approval")
    }));
    set_declared_home(&did, SEQUENCER);
    // Minting a code pins the proven custodian (`CB-48`).
    let bootstrap_recovery_code = dev1.create_recovery_code_live().await.unwrap();

    let calls_before_delete = WORLD.with(|c| c.borrow().calls.clone());
    let error = dev2.delete_account_data().await.unwrap_err();
    assert!(
        catbird_mls_web::wasm_error::js_error_diagnostic(&error).contains("DevicePendingApproval")
    );
    assert!(dev2.is_device_pending_approval().unwrap());
    WORLD.with(|c| assert_eq!(c.borrow().calls, calls_before_delete));
    assert_eq!(
        device_call_count("blue.catbird.chat.publishDirectRequestKeys", dev2_id),
        0,
        "pending_approval device must skip publishDirectRequestKeys (#87/#89)"
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.replenishKeyPackages", dev2_id),
        0,
        "pending_approval device must skip replenishKeyPackages (#87/#89)"
    );
    let replenish_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev2
            .replenish_key_packages(4)
            .await
            .expect_err("pending_approval replenish must fail closed"),
    );
    assert!(
        replenish_err.contains("DevicePendingApproval"),
        "{replenish_err}"
    );
    let listed_pending: Vec<RegisteredDeviceInfo> =
        serde_wasm_bindgen::from_value(dev2.list_devices().await.unwrap()).unwrap();
    assert_eq!(listed_pending.len(), 2);
    assert!(listed_pending
        .iter()
        .any(|d| d.device_id == dev2_id && d.status == "pending_approval" && d.is_current_device));

    // 3. Pending device `dev2` must fail closed on both `approveDevice` and `approveDeviceWithKey`
    //    before issuing any network call (`f960d8bb` / SOL `210a4891`).
    let calls_before_pending_approve = WORLD.with(|c| c.borrow().calls.clone());
    let pending_approve_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev2
            .approve_device(dev1_id.into())
            .await
            .expect_err("pending_approval approveDevice must fail closed"),
    );
    assert!(
        pending_approve_err.contains("DevicePendingApproval"),
        "{pending_approve_err}"
    );
    let forged_key = [0x42u8; 32];
    let pending_approve_key_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev2
            .approve_device_with_key(dev1_id.into(), &forged_key, 1)
            .await
            .expect_err("pending_approval approveDeviceWithKey must fail closed"),
    );
    assert!(
        pending_approve_key_err.contains("DevicePendingApproval"),
        "{pending_approve_key_err}"
    );
    WORLD.with(|c| assert_eq!(c.borrow().calls, calls_before_pending_approve));

    // 3b. Active `dev1` calling `approveDeviceWithKey` with an unverified/mismatched key or
    //     unregistered device ID must fail closed without submitting `approveDevice`.
    let approve_calls_before_forged = call_count("blue.catbird.chat.approveDevice");
    let mismatched_key_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .approve_device_with_key(dev2_id.into(), &forged_key, 1)
            .await
            .expect_err("approveDeviceWithKey must reject key mismatch against PDS"),
    );
    assert!(
        mismatched_key_err.contains("mismatch") || mismatched_key_err.contains("PDS"),
        "{mismatched_key_err}"
    );
    let unknown_dev_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .approve_device_with_key(
                "00000000-0000-4000-8000-000000000199".into(),
                &forged_key,
                1,
            )
            .await
            .expect_err("approveDeviceWithKey must reject unknown device missing from PDS"),
    );
    assert!(
        unknown_dev_err.contains("missing verified PDS"),
        "{unknown_dev_err}"
    );
    assert_eq!(
        call_count("blue.catbird.chat.approveDevice"),
        approve_calls_before_forged,
        "rejected approveDeviceWithKey calls must never submit approveDevice"
    );

    // 3c. Sibling `dev1` attempts `approveDevice` and `approveDeviceWithKey` while PDS `sync.getRecord`
    //     serves a tampered CARv1: `D-1` CARv1 MST/value verification MUST reject before signing `#deviceApprovalBody`.
    WORLD.with(|c| {
        c.borrow_mut().repo_proof_fault = Some((
            did.clone(),
            "blue.catbird.chat.device".into(),
            "tampered_value",
        ));
    });
    let tamper_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .approve_device(dev2_id.into())
            .await
            .expect_err("tampered CARv1 repo_proof must fail closed (D-1)"),
    );
    assert!(
        tamper_err.contains("CARv1") || tamper_err.contains("I4"),
        "{tamper_err}"
    );
    let tamper_key_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .approve_device_with_key(dev2_id.into(), &forged_key, 1)
            .await
            .expect_err("approveDeviceWithKey must reject tampered CARv1 repo_proof (D-1)"),
    );
    assert!(
        tamper_key_err.contains("CARv1") || tamper_key_err.contains("I4"),
        "{tamper_key_err}"
    );
    assert_eq!(
        call_count("blue.catbird.chat.approveDevice"),
        approve_calls_before_forged,
        "tampered CARv1 must never submit approveDevice"
    );

    // Clear fault -> `dev1.approve_device(dev2)` verifies CARv1 proof and promotes `dev2`.
    WORLD.with(|c| c.borrow_mut().repo_proof_fault = None);
    dev1.approve_device(dev2_id.into()).await.unwrap();

    // 4. `dev2` re-runs `enrollDevice` -> promotes to active, publishes DR keys + replenishes KPs!
    let _ = enroll(&dev2).await;
    let _: LabyrinthBackupStatus = serde_wasm_bindgen::from_value(
        dev2.restore_with_recovery_code_live(bootstrap_recovery_code)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(
        !dev2.is_device_pending_approval().unwrap(),
        "approved device must clear pending_approval"
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.publishDirectRequestKeys", dev2_id),
        1
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.replenishKeyPackages", dev2_id),
        1
    );
    drop(dev2);

    // 5. Self-revoke fails closed, and an archive rotation failure is never reported as success.
    let _old_recovery_code = dev1.create_recovery_code_live().await.unwrap();
    let acknowledged: LabyrinthBackupStatus =
        serde_wasm_bindgen::from_value(dev1.acknowledge_recovery_attention().unwrap()).unwrap();
    assert!(!acknowledged.recovery_needs_attention);

    let self_revoke_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .revoke_device(dev1_id.into())
            .await
            .expect_err("self-revoke must fail closed"),
    );
    assert!(
        self_revoke_err.contains("retireCurrentDevice"),
        "{self_revoke_err}"
    );
    // Once pinned, a changed `#mls_ds` home no longer affects the custodian (`CB-48`): the revoke
    // gets past the pin and fails only at the injected archive fault.
    set_declared_home(&did, "did:web:other.catbird.test");
    let revoke_calls_before = call_count("blue.catbird.chat.revokeDevice");
    WORLD.with(|cell| cell.borrow_mut().space_apply_fault = true);
    let archive_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .revoke_device(dev2_id.into())
            .await
            .expect_err("archive rotation failure must not be reported as revoke success"),
    );
    assert!(
        archive_err.contains("injected archive failure"),
        "{archive_err}"
    );
    assert_eq!(
        call_count("blue.catbird.chat.revokeDevice"),
        revoke_calls_before + 1
    );
    let failed_status: LabyrinthBackupStatus =
        serde_wasm_bindgen::from_value(dev1.labyrinth_status().unwrap()).unwrap();
    assert!(
        failed_status.recovery_needs_attention,
        "pre-rotation replacement-code reminder must survive archive failure"
    );

    drop(dev1);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev2_id));
}

/// Live Recovery Code + Passkey PRF enrollment/restore. Ordinary sync must retry a held epoch even
/// with an empty archive queue, and retain a durable activation retry across reopen.
#[wasm_bindgen_test]
async fn recovery_code_and_passkey_prf_live_restore_promote_pending_approval_device() {
    let _fx = install_fixture();
    let did = make_did("wave2recoverprf");
    let dev1_id = "00000000-0000-4000-8000-000000000201";
    let dev2_id = "00000000-0000-4000-8000-000000000202";
    let dev3_id = "00000000-0000-4000-8000-000000000203";

    let cred_id = b"webauthn-cred-wave2-01";
    let prf_secret = [0x42u8; 32];

    // 1. `dev1` enables Labyrinth live, creates a live 40-char recovery code, and registers Passkey PRF.
    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    let _ = dev1.enable_labyrinth_live().await.unwrap();
    let recovery_code = dev1.create_recovery_code_live().await.unwrap();
    assert!(!recovery_code.is_empty());
    let prf_status: LabyrinthBackupStatus = serde_wasm_bindgen::from_value(
        dev1.register_passkey_prf_live(
            cred_id,
            &prf_secret,
            Some("passkey.catbird.blue".to_owned()),
        )
        .await
        .unwrap(),
    )
    .unwrap();
    assert!(prf_status.has_passkey_prf);
    assert!(prf_status.has_recovery_code);
    let share_capabilities_before =
        call_count("blue.catbird.partridge.getRecoveryShareCapabilities");
    let share_reads_before = call_count("blue.catbird.partridge.getRecoveryShare");

    // 2. `dev2` restores while epoch publication is held. A later ordinary sync publishes the
    //    held head despite an empty archive queue, but its first authoritative mls-ds activation
    //    read fails. Pending local enrollment and the durable refresh intent must survive.
    let dev2 = open_client(&did, dev2_id).await;
    let _ = enroll(&dev2).await;
    assert!(dev2.is_device_pending_approval().unwrap());
    WORLD.with(|cell| {
        let mut world = cell.borrow_mut();
        world.epoch_publish_not_authorized_once = true;
        world.get_own_devices_fault_once = true;
    });
    let restored2: LabyrinthBackupStatus = serde_wasm_bindgen::from_value(
        dev2.restore_with_recovery_code_live(recovery_code)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(restored2.epoch_seq >= 1);
    assert!(
        restored2.pending_directory_epoch.is_some(),
        "NotAuthorized publication must leave a verified held epoch"
    );
    assert!(dev2.is_device_pending_approval().unwrap());
    assert_eq!(
        device_call_count("blue.catbird.chat.publishDirectRequestKeys", dev2_id),
        0
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.replenishKeyPackages", dev2_id),
        0
    );

    assert_eq!(
        dev2.flush_labyrinth_queue().await.unwrap(),
        0,
        "the lifecycle retry must not depend on queued archive work"
    );
    dev2.sync().await.unwrap();
    let published2: LabyrinthBackupStatus =
        serde_wasm_bindgen::from_value(dev2.labyrinth_status().unwrap()).unwrap();
    assert!(
        published2.pending_directory_epoch.is_none(),
        "ordinary sync must publish the held epoch"
    );
    let directory_status = WORLD.with(|cell| {
        cell.borrow()
            .ds_devices
            .get(&did)
            .and_then(|devices| devices.iter().find(|device| device.device_id == dev2_id))
            .map(|device| device.status.clone())
    });
    assert_eq!(directory_status.as_deref(), Some("active"));
    assert!(
        dev2.is_device_pending_approval().unwrap(),
        "failed authoritative activation refresh must retain local pending state"
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.publishDirectRequestKeys", dev2_id),
        0
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.replenishKeyPackages", dev2_id),
        0
    );

    drop(dev2);
    let dev2 = open_client(&did, dev2_id).await;
    assert!(
        dev2.is_device_pending_approval().unwrap(),
        "local pending state must survive reopen"
    );
    assert_eq!(
        dev2.flush_labyrinth_queue().await.unwrap(),
        0,
        "the durable activation retry must not depend on queued archive work"
    );
    dev2.sync().await.unwrap();
    let retried2: LabyrinthBackupStatus =
        serde_wasm_bindgen::from_value(dev2.labyrinth_status().unwrap()).unwrap();
    assert!(retried2.pending_directory_epoch.is_none());
    assert!(
        !dev2.is_device_pending_approval().unwrap(),
        "durable intent must retry and clear pending only after mls-ds confirms active"
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.publishDirectRequestKeys", dev2_id),
        1
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.replenishKeyPackages", dev2_id),
        1
    );

    // 3. `dev3` enrolls as `pending_approval`, rejects wrong PRF output, then restores + promotes
    //    via `restoreWithPasskeyPrf`!
    let dev3 = open_client(&did, dev3_id).await;
    let _ = enroll(&dev3).await;
    assert!(dev3.is_device_pending_approval().unwrap());
    let wrong_prf = [0x99u8; 32];
    assert!(
        dev3.restore_with_passkey_prf(cred_id, &wrong_prf)
            .await
            .is_err(),
        "wrong Passkey PRF output must fail closed"
    );
    assert!(dev3.is_device_pending_approval().unwrap());

    let restored3: LabyrinthBackupStatus = serde_wasm_bindgen::from_value(
        dev3.restore_with_passkey_prf(cred_id, &prf_secret)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(restored3.epoch_seq >= 2);
    assert!(
        !dev3.is_device_pending_approval().unwrap(),
        "passkey PRF restore must promote pending_approval device"
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.publishDirectRequestKeys", dev3_id),
        1
    );
    drop(dev1);
    drop(dev2);
    // New codes are version 3, so each of the two successful restores reads its server share
    // once. The retried syncs, the reopen and the wrong PRF output must not reach the service.
    assert_eq!(
        call_count("blue.catbird.partridge.getRecoveryShareCapabilities"),
        share_capabilities_before + 2,
        "only the code restore and the passkey restore may contact the share service"
    );
    assert_eq!(
        call_count("blue.catbird.partridge.getRecoveryShare"),
        share_reads_before + 2,
        "only the code restore and the passkey restore may read a share"
    );
    drop(dev3);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev2_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev3_id));
}

/// A version-3 code is matched against stored bundles before its version controls routing.
/// Its fetch token never reaches a service until the account declaration is proven and pinned.
#[wasm_bindgen_test]
async fn v3_recovery_uses_only_the_proven_home_share_service() {
    let _fx = install_fixture();
    let did = make_did("wave2v3recover");
    let dev1_id = "00000000-0000-4000-8000-000000000211";
    let dev2_id = "00000000-0000-4000-8000-000000000212";

    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    let _ = dev1.enable_labyrinth_live().await.unwrap();
    let _existing_code = dev1.create_recovery_code_live().await.unwrap();
    let v3_code = RecoveryCode::from_entropy_symbols_v3(&[7u8; 34]);
    seed_fake_v3_bundle(&did, &v3_code);

    let dev2 = open_client(&did, dev2_id).await;
    let _ = enroll(&dev2).await;
    set_declared_home(&did, "did:web:other.catbird.test");
    let capabilities_before = call_count("blue.catbird.partridge.getRecoveryShareCapabilities");
    // Creating the code above reads its share back once to verify it.
    let shares_before = call_count("blue.catbird.partridge.getRecoveryShare");
    let unproven = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev2
            .restore_with_recovery_code_live(v3_code.to_string())
            .await
            .expect_err("v3 share routing must fail before an unproven home service"),
    );
    assert!(unproven.contains("configured service"), "{unproven}");
    assert_eq!(
        call_count("blue.catbird.partridge.getRecoveryShareCapabilities"),
        capabilities_before
    );
    assert_eq!(
        call_count("blue.catbird.partridge.getRecoveryShare"),
        shares_before
    );

    set_declared_home(&did, SEQUENCER);
    let missing_share = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev2
            .restore_with_recovery_code_live(v3_code.to_string())
            .await
            .expect_err("known v3 bundle without its server share must fail closed"),
    );
    assert!(
        missing_share.contains("RecoveryShareUnavailable")
            || missing_share
                .to_ascii_lowercase()
                .contains("recovery share unavailable"),
        "{missing_share}"
    );
    assert_eq!(
        call_count("blue.catbird.partridge.getRecoveryShareCapabilities"),
        capabilities_before + 1
    );
    assert_eq!(
        call_count("blue.catbird.partridge.getRecoveryShare"),
        shares_before + 1
    );
    assert_eq!(call_count("com.atproto.identity.resolveDid"), 0);

    drop(dev1);
    drop(dev2);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev2_id));
}

#[wasm_bindgen_test]
async fn labyrinth_only_revoke_returns_replacement_code_and_durable_attention() {
    let _fx = install_fixture();
    let did = make_did("wave2labrevoke");
    let dev1_id = "00000000-0000-4000-8000-000000000221";
    let dev2_id = "00000000-0000-4000-8000-000000000222";

    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    let _ = dev1.enable_labyrinth_live().await.unwrap();
    let bootstrap_recovery_code = dev1.create_recovery_code_live().await.unwrap();
    let dev2 = open_client(&did, dev2_id).await;
    let _ = enroll(&dev2).await;
    dev1.approve_device(dev2_id.into()).await.unwrap();
    let _ = enroll(&dev2).await;
    let _: LabyrinthBackupStatus = serde_wasm_bindgen::from_value(
        dev2.restore_with_recovery_code_live(bootstrap_recovery_code)
            .await
            .unwrap(),
    )
    .unwrap();

    let devices: Vec<RegisteredDeviceInfo> =
        serde_wasm_bindgen::from_value(dev1.list_devices().await.unwrap()).unwrap();
    let target = devices
        .iter()
        .find(|device| device.device_id == dev2_id)
        .and_then(|device| device.labyrinth_device_key_hex.clone())
        .expect("active sibling Labyrinth device key");
    let old_code = dev1.create_recovery_code_live().await.unwrap();
    let _: LabyrinthBackupStatus =
        serde_wasm_bindgen::from_value(dev1.acknowledge_recovery_attention().unwrap()).unwrap();

    let outcome: LabyrinthRevocationOutcome =
        serde_wasm_bindgen::from_value(dev1.revoke_labyrinth_device(target).await.unwrap())
            .unwrap();
    let replacement = outcome
        .rekeyed_recovery_code
        .expect("replacement recovery code reaches the caller");
    // `assert!` rather than `assert_ne!`, so a failure never prints a code.
    assert!(RecoveryCode::parse(&replacement).is_ok());
    assert!(replacement != old_code);
    assert!((1..1 << 53).contains(&outcome.status.recovery_generation));
    assert!(outcome.status.recovery_needs_attention);

    drop(dev1);
    drop(dev2);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev2_id));
}

/// Move the last background attempt far into the past, as if its retry delay had run out.
/// Returns the consecutive failures recorded so far. No client may hold the database.
fn expire_upkeep_delay(did: &str, device_id: &str) -> u32 {
    account_db(did, device_id)
        .write_tx(|tx| {
            let raw = tx.get_labyrinth_state("archive_upkeep")?.unwrap();
            let (failures, _): (u32, i64) = serde_json::from_slice(&raw).unwrap();
            tx.put_labyrinth_state(
                "archive_upkeep",
                &serde_json::to_vec(&(failures, 0_i64)).unwrap(),
                1,
            )?;
            Ok(failures)
        })
        .unwrap()
}

fn unfinished_removals(did: &str, device_id: &str) -> Option<String> {
    account_db(did, device_id)
        .backend()
        .get_account_meta("web.unfinished_device_removals")
        .unwrap()
}

fn archive_status(client: &WasmMlsClient) -> LabyrinthBackupStatus {
    serde_wasm_bindgen::from_value(client.labyrinth_status().unwrap()).unwrap()
}

fn batch_count() -> usize {
    WORLD.with(|c| {
        c.borrow()
            .space_records
            .keys()
            .filter(|(_, _, col, _)| col == "blue.catbird.partridge.batch")
            .count()
    })
}

/// Approve `dev2` and restore the archive on it, so removing it needs a backup key change.
/// The primary has not seen the epoch that the restore created.
async fn add_archive_sibling(dev1: &WasmMlsClient, did: &str, dev2_id: &str) {
    let bootstrap = dev1.create_recovery_code_live().await.unwrap();
    let dev2 = open_client(did, dev2_id).await;
    let _ = enroll(&dev2).await;
    dev1.approve_device(dev2_id.into()).await.unwrap();
    let _ = enroll(&dev2).await;
    dev2.restore_with_recovery_code_live(bootstrap)
        .await
        .unwrap();
    drop(dev2);
    dev1.acknowledge_recovery_attention().unwrap();
    assert!(!archive_status(dev1).recovery_needs_attention);
}

/// A removal whose backup key change fails has already told peers to stop trusting the device.
/// Later flushes finish it on a backoff, archive messages meanwhile, and leave the reminder set.
#[wasm_bindgen_test]
async fn flush_finishes_a_device_removal_whose_key_change_failed() {
    let _fx = install_fixture();
    let did = make_did("wave2finishremoval");
    let bob = make_did("wave2finishbob");
    let dev1_id = "00000000-0000-4000-8000-000000000231";
    let dev2_id = "00000000-0000-4000-8000-000000000232";
    let bob_dev = "00000000-0000-4000-8000-000000000233";
    let cid = "00000000-0000-4000-8000-0000000c0231";

    let bob_client = open_client(&bob, bob_dev).await;
    let _ = enroll(&bob_client).await;
    bob_client.enable_labyrinth_live().await.unwrap();
    drop(bob_client);

    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    dev1.enable_labyrinth_live().await.unwrap();
    dev1.create_group(
        cid.into(),
        SEQUENCER.into(),
        serde_wasm_bindgen::to_value(&vec![bob.clone()]).unwrap(),
        Some("Removal".into()),
        None,
    )
    .await
    .unwrap();
    add_archive_sibling(&dev1, &did, dev2_id).await;

    // One message waits in the archive queue.
    WORLD.with(|cell| cell.borrow_mut().space_apply_fault = true);
    dev1.send_message(
        cid.into(),
        "00000000-0000-4000-8000-0000000d0231".into(),
        "queued".into(),
    )
    .await
    .unwrap();
    WORLD.with(|cell| {
        let mut world = cell.borrow_mut();
        world.space_apply_fault = false;
        world.epoch_write_fault = true;
    });
    let batches_before = batch_count();

    let error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .revoke_device(dev2_id.into())
            .await
            .expect_err("a failed key change must not be reported as success"),
    );
    assert!(error.contains("injected epoch failure"), "{error}");
    let revocation_key = (did.clone(), dev2_id.to_owned());
    assert!(
        WORLD.with(|c| c
            .borrow()
            .chat_device_revocations
            .contains_key(&revocation_key)),
        "the revocation must be published before the key change"
    );
    let epoch_before = archive_status(&dev1).epoch_seq;
    assert!(archive_status(&dev1).recovery_needs_attention);
    dev1.acknowledge_recovery_attention().unwrap();
    drop(dev1);
    assert!(unfinished_removals(&did, dev1_id)
        .unwrap()
        .contains(dev2_id));

    // The retry fails again, but the queued message is archived.
    assert_eq!(expire_upkeep_delay(&did, dev1_id), 1);
    let dev1 = open_client(&did, dev1_id).await;
    let error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .flush_labyrinth_queue()
            .await
            .expect_err("an unfinished removal is reported"),
    );
    assert!(error.contains("injected epoch failure"), "{error}");
    assert_eq!(batch_count(), batches_before + 1);

    // The service recovers, but the next attempt waits for the backoff.
    WORLD.with(|cell| cell.borrow_mut().epoch_write_fault = false);
    assert_eq!(dev1.flush_labyrinth_queue().await.unwrap(), 0);
    assert_eq!(archive_status(&dev1).epoch_seq, epoch_before);
    dev1.acknowledge_recovery_attention().unwrap();
    drop(dev1);
    assert_eq!(expire_upkeep_delay(&did, dev1_id), 2);

    let dev1 = open_client(&did, dev1_id).await;
    assert_eq!(dev1.flush_labyrinth_queue().await.unwrap(), 0);
    let finished = archive_status(&dev1);
    assert!(finished.epoch_seq > epoch_before);
    assert!(
        finished.recovery_needs_attention,
        "nobody has seen the replacement code"
    );
    dev1.acknowledge_recovery_attention().unwrap();
    drop(dev1);
    assert!(unfinished_removals(&did, dev1_id).is_none());

    // Nothing is left to finish, so a later pass changes nothing.
    assert_eq!(expire_upkeep_delay(&did, dev1_id), 0);
    let dev1 = open_client(&did, dev1_id).await;
    assert_eq!(dev1.flush_labyrinth_queue().await.unwrap(), 0);
    let idle = archive_status(&dev1);
    assert_eq!(idle.epoch_seq, finished.epoch_seq);
    assert!(!idle.recovery_needs_attention);

    drop(dev1);
    for (did, device) in [(&did, dev1_id), (&did, dev2_id), (&bob, bob_dev)] {
        let _ = SqliteConn::delete_opfs_database(&db_path_for(did, device));
    }
}

/// The app can stop after the removal is saved and before the key change starts. The archive
/// session then knows nothing of it, and with an empty queue only sync is left to finish it.
#[wasm_bindgen_test]
async fn sync_finishes_a_saved_device_removal_with_an_empty_queue() {
    let _fx = install_fixture();
    let did = make_did("wave2savedremoval");
    let dev1_id = "00000000-0000-4000-8000-000000000241";
    let dev2_id = "00000000-0000-4000-8000-000000000242";

    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    dev1.enable_labyrinth_live().await.unwrap();
    add_archive_sibling(&dev1, &did, dev2_id).await;
    let epoch_before = archive_status(&dev1).epoch_seq;
    drop(dev1);

    let key = WORLD.with(|c| {
        c.borrow().ds_devices[&did]
            .iter()
            .find(|device| device.device_id == dev2_id)
            .map(|device| hex::encode(&device.signature_public_key))
            .unwrap()
    });
    account_db(&did, dev1_id)
        .write_tx(|tx| {
            tx.put_account_meta(
                "web.unfinished_device_removals",
                &json!({ dev2_id: key }).to_string(),
                1,
            )
        })
        .unwrap();

    let dev1 = open_client(&did, dev1_id).await;
    dev1.sync().await.unwrap();
    let finished = archive_status(&dev1);
    assert!(finished.epoch_seq > epoch_before);
    assert!(finished.recovery_needs_attention);
    drop(dev1);
    assert!(unfinished_removals(&did, dev1_id).is_none());

    // Removing it by hand as well still works and publishes the revocation.
    let dev1 = open_client(&did, dev1_id).await;
    let report: DeviceRevocationReport =
        serde_wasm_bindgen::from_value(dev1.revoke_device(dev2_id.into()).await.unwrap()).unwrap();
    assert!(report.pds_record_deleted);
    // The record exists now, and this device's own signature on it is accepted.
    let again: DeviceRevocationReport =
        serde_wasm_bindgen::from_value(dev1.revoke_device(dev2_id.into()).await.unwrap()).unwrap();
    assert!(again.pds_record_deleted);

    drop(dev1);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev2_id));
}

/// An enrolled OTC responder must persist and inspect the reconciled archive status before it
/// exposes a code. `SessionDeps::open` may return a session after a held head retry failed; that
/// suppressed error and pending epoch still forbid the offer. The stateless new-device path does
/// not have an enrolled archive to reconcile.
#[wasm_bindgen_test]
async fn otc_offer_requires_reconciled_persisted_directory_status() {
    let _fx = install_fixture();
    let stateless_did = make_did("wave2otcstateless");
    let stateless_id = "00000000-0000-4000-8000-000000000311";
    let stateless = open_client(&stateless_did, stateless_id).await;
    let stateless_offer: OtcPairingOffer =
        serde_wasm_bindgen::from_value(stateless.initiate_otc_pairing().await.unwrap()).unwrap();
    assert_eq!(stateless_offer.six_digit_code.len(), 6);
    drop(stateless);

    let did = make_did("wave2otcreadiness");
    let dev1_id = "00000000-0000-4000-8000-000000000312";
    let dev2_id = "00000000-0000-4000-8000-000000000313";
    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    let _ = dev1.enable_labyrinth_live().await.unwrap();
    let recovery_code = dev1.create_recovery_code_live().await.unwrap();

    let dev2 = open_client(&did, dev2_id).await;
    let _ = enroll(&dev2).await;
    WORLD.with(|cell| cell.borrow_mut().epoch_publish_not_authorized_once = true);
    let held: LabyrinthBackupStatus = serde_wasm_bindgen::from_value(
        dev2.restore_with_recovery_code_live(recovery_code)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(held.pending_directory_epoch.is_some());

    WORLD.with(|cell| cell.borrow_mut().epoch_publish_not_authorized_once = true);
    let error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev2
            .initiate_otc_pairing()
            .await
            .expect_err("a suppressed directory publication failure must forbid an OTC offer"),
    );
    assert!(
        error.contains("archive directory is not ready")
            || error.contains("pending directory publication"),
        "{error}"
    );
    let persisted: LabyrinthBackupStatus =
        serde_wasm_bindgen::from_value(dev2.labyrinth_status().unwrap()).unwrap();
    assert!(persisted.pending_directory_epoch.is_some());
    assert!(persisted.directory_publication_error.is_some());
    assert!(persisted.directory_publication_stalled);

    let offer: OtcPairingOffer =
        serde_wasm_bindgen::from_value(dev2.initiate_otc_pairing().await.unwrap()).unwrap();
    assert_eq!(offer.six_digit_code.len(), 6);
    let reconciled: LabyrinthBackupStatus =
        serde_wasm_bindgen::from_value(dev2.labyrinth_status().unwrap()).unwrap();
    assert!(reconciled.pending_directory_epoch.is_none());
    assert!(reconciled.directory_publication_error.is_none());

    drop(dev1);
    drop(dev2);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&stateless_did, stateless_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev2_id));
}

/// Live `D-4` 2-device CPace + ML-KEM-768 OTC pairing (`startOtcPairing`, `initiateOtcPairing`,
/// `respondOtcPairing`, `completeLiveOtcPairing`) + monotonic `readState` (`MAX`).
#[wasm_bindgen_test]
async fn live_d4_otc_pairing_and_read_state() {
    let _fx = install_fixture();
    let did = make_did("wave2otccircles");
    let dev1_id = "00000000-0000-4000-8000-000000000301";
    let dev2_id = "00000000-0000-4000-8000-000000000302";

    // 1. `dev1` enrolls, enables Labyrinth live, exercises `readState` (`MAX`).
    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    let _ = dev1.enable_labyrinth_live().await.unwrap();

    let cid = "00000000-0000-4000-8000-0000000c0301";
    let initial_rs: Option<MailboxReadStateRecord> =
        serde_wasm_bindgen::from_value(dev1.get_read_state(cid.into()).await.unwrap()).unwrap();
    assert!(initial_rs.is_none());

    let rs5: MailboxReadStateRecord =
        serde_wasm_bindgen::from_value(dev1.advance_read_state(cid.into(), 5).await.unwrap())
            .unwrap();
    assert_eq!(rs5.read_through_seq, 5);
    let rs12: MailboxReadStateRecord =
        serde_wasm_bindgen::from_value(dev1.advance_read_state(cid.into(), 12).await.unwrap())
            .unwrap();
    assert_eq!(rs12.read_through_seq, 12);
    let rs_regressed: MailboxReadStateRecord =
        serde_wasm_bindgen::from_value(dev1.advance_read_state(cid.into(), 7).await.unwrap())
            .unwrap();
    assert_eq!(
        rs_regressed.read_through_seq, 12,
        "advanceReadState must enforce monotonic MAX"
    );
    let all_rs: Vec<MailboxReadStateRecord> =
        serde_wasm_bindgen::from_value(dev1.list_read_states().await.unwrap()).unwrap();
    assert_eq!(all_rs.len(), 1);
    assert_eq!(all_rs[0].read_through_seq, 12);

    // 2. `dev1` reconciles its archive, then prepares an OTC offer via `initiateOtcPairing`.
    let offer: OtcPairingOffer =
        serde_wasm_bindgen::from_value(dev1.initiate_otc_pairing().await.unwrap()).unwrap();
    let code = offer.six_digit_code;

    // 3. `dev2` enrolls (`pending_approval`), calls `startOtcPairing(code)` writing `OtcSession` to
    //    `OwnerMailbox` Space, `dev1` calls `respondOtcPairing`, and `dev2` completes via
    //    `completeLiveOtcPairing(code)` -> promotes `dev2` to active!
    let dev2 = open_client(&did, dev2_id).await;
    let _ = enroll(&dev2).await;
    assert!(dev2.is_device_pending_approval().unwrap());
    let initiated: OtcInitiatedSession =
        serde_wasm_bindgen::from_value(dev2.start_otc_pairing(code.clone()).await.unwrap())
            .unwrap();
    assert_eq!(initiated.initiator_mlkem768_ek_len, 1184);

    assert!(
        dev1.respond_otc_pairing(initiated.session_id_hex.clone(), Some("000000".into()))
            .await
            .is_err(),
        "wrong 6-digit code must fail closed on respondOtcPairing"
    );
    dev1.respond_otc_pairing(initiated.session_id_hex.clone(), None)
        .await
        .unwrap();

    assert!(
        dev2.complete_live_otc_pairing("111111".into())
            .await
            .is_err(),
        "wrong code on completeLiveOtcPairing must fail closed without consuming pending initiator"
    );
    let done2: OtcPairingCompletion =
        serde_wasm_bindgen::from_value(dev2.complete_live_otc_pairing(code).await.unwrap())
            .unwrap();
    assert_eq!(done2.initiator_mlkem768_ek_len, 1184);
    assert_eq!(done2.responder_mlkem768_ct_len, 1088);
    assert!(
        !dev2.is_device_pending_approval().unwrap(),
        "completeLiveOtcPairing must promote pending_approval device"
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.publishDirectRequestKeys", dev2_id),
        1
    );
    drop(dev1);
    drop(dev2);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev2_id));
}

/// Space attachments (`FC-07` `"{spaceURI}|{repoDID}|{cid}"`), image & WebAudio/Opus voice sends
/// (`FC-09`, zero `audiopus_sys`), `flushLabyrinthQueue` + `verifyAndReindexHistory`,
/// `leaveConversation` (`LastAdminCannotLeave`, `#zeroLeafLeaveBody`, `#leaveRequestBody`, `direct`
/// close) + `fulfillPendingGroupLeaves` (`#leaveCommitFulfillmentBody`), `retireCurrentDevice`, and
/// `D-3` fail-closed `deleteAccountData`.
#[wasm_bindgen_test]
async fn space_attachments_voice_reindex_leave_and_fail_closed_d3_delete() {
    let _fx = install_fixture();
    let alice = make_did("wave2mediaalice");
    let bob = make_did("wave2mediabob");
    let alice_dev = "00000000-0000-4000-8000-000000000401";
    let bob_dev = "00000000-0000-4000-8000-000000000402";

    // Enroll Bob first so his PDS `blue.catbird.chat.device` record exists for `I4` CARv1 checks.
    let bob_client = open_client(&bob, bob_dev).await;
    let _ = enroll(&bob_client).await;
    let _ = bob_client.enable_labyrinth_live().await.unwrap();
    drop(bob_client);

    // Enroll Alice, enable Labyrinth live, and create a group conversation.
    let alice_client = open_client(&alice, alice_dev).await;
    let _ = enroll(&alice_client).await;
    let _ = alice_client.enable_labyrinth_live().await.unwrap();

    let cid = "00000000-0000-4000-8000-0000000c0401";
    let peers_js = serde_wasm_bindgen::to_value(&vec![bob.clone()]).unwrap();
    let _ = alice_client
        .create_group(
            cid.into(),
            SEQUENCER.into(),
            peers_js,
            Some("Wave-2 Media Group".into()),
            Some("Space attachments + voice".into()),
        )
        .await
        .unwrap();

    // 1. Upload & download encrypted Space image attachment (`FC-07`) + `sendMediaAttachmentMessage`.
    let img_bytes = b"\x89PNG\r\n\x1a\nwave2-encrypted-space-image";
    let uploaded_img_js = alice_client
        .upload_conversation_attachment(cid.into(), img_bytes, "image/png".into())
        .await
        .unwrap();
    let uploaded_img: UploadedConversationAttachment =
        serde_wasm_bindgen::from_value(uploaded_img_js.clone()).unwrap();
    assert_eq!(
        uploaded_img.locator,
        format!("{}|{}|{}", uploaded_img.space_uri, alice, uploaded_img.cid)
    );
    let decrypted_img = alice_client
        .download_conversation_attachment(
            uploaded_img.locator.clone(),
            &uploaded_img.symmetric_key,
            &uploaded_img.iv,
            Some(uploaded_img.ciphertext_sha256.clone()),
        )
        .await
        .unwrap();
    assert_eq!(decrypted_img, img_bytes);

    let mut bad_sha = uploaded_img.ciphertext_sha256.clone();
    bad_sha[0] ^= 0xff;
    assert!(
        alice_client
            .download_conversation_attachment(
                uploaded_img.locator.clone(),
                &uploaded_img.symmetric_key,
                &uploaded_img.iv,
                Some(bad_sha),
            )
            .await
            .is_err(),
        "tampered SHA-256 must fail closed before returning attachment plaintext"
    );

    let img_mid = "00000000-0000-4000-8000-0000000d0401";
    let img_row: MessageRow = serde_wasm_bindgen::from_value(
        alice_client
            .send_media_attachment_message(
                cid.into(),
                img_mid.into(),
                "Check out this photo".into(),
                uploaded_img_js,
                Some(640),
                Some(480),
                Some("A test PNG".into()),
                None,
                JsValue::NULL,
                None,
                None,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let img_payload = MLSMessagePayload::decode(img_row.plaintext_json.as_bytes()).unwrap();
    assert_eq!(img_payload.text.as_deref(), Some("Check out this photo"));

    // 2. Upload & send WebAudio/Opus voice message (`FC-09`, `audio/webm;codecs=opus`).
    let opus_bytes = b"\x1a\x45\xdf\xa3webm-opus-voice-clip-payload";
    let uploaded_voice_js = alice_client
        .upload_conversation_attachment(cid.into(), opus_bytes, "audio/webm;codecs=opus".into())
        .await
        .unwrap();
    let uploaded_voice: UploadedConversationAttachment =
        serde_wasm_bindgen::from_value(uploaded_voice_js.clone()).unwrap();
    let voice_mid = "00000000-0000-4000-8000-0000000d0402";
    let waveform_js = serde_wasm_bindgen::to_value(&vec![0.15_f32, 0.55, 0.9, 0.4]).unwrap();
    WORLD.with(|cell| cell.borrow_mut().space_apply_fault = true);
    let voice_row: MessageRow = serde_wasm_bindgen::from_value(
        alice_client
            .send_media_attachment_message(
                cid.into(),
                voice_mid.into(),
                String::new(),
                uploaded_voice_js,
                None,
                None,
                None,
                Some(2_400),
                waveform_js,
                Some("hello from web audio".into()),
                None,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(voice_row.plaintext_json.contains(&uploaded_voice.locator));

    // 2b. Disallowed MIME types must be rejected on both upload and audio embed send.
    for bad_mime in ["text/html", "image/svg+xml", "application/javascript"] {
        assert!(
            alice_client
                .upload_conversation_attachment(cid.into(), opus_bytes, bad_mime.into())
                .await
                .is_err(),
            "upload_conversation_attachment must reject disallowed MIME `{bad_mime}`"
        );
        let mut forged_upload = uploaded_voice.clone();
        forged_upload.mime_type = bad_mime.into();
        let forged_js = serde_wasm_bindgen::to_value(&forged_upload).unwrap();
        assert!(
            alice_client
                .send_media_attachment_message(
                    cid.into(),
                    "00000000-0000-4000-8000-0000000d0409".into(),
                    String::new(),
                    forged_js,
                    None,
                    None,
                    None,
                    Some(1_000),
                    JsValue::NULL,
                    None,
                    None,
                )
                .await
                .is_err(),
            "send_media_attachment_message must reject disallowed audio MIME `{bad_mime}`"
        );
    }

    // A joined-room poll with no new entries still flushes old debt. The server can only
    // acknowledge this sequence after its batch is durable; no external flush is required.
    assert_eq!(alice_client.sync_joined_conversations().await.unwrap(), 0);
    assert!(
        WORLD.with(|c| c.borrow().acknowledgements.get(cid).copied().unwrap_or(0)) < voice_row.seq
    );
    WORLD.with(|cell| cell.borrow_mut().space_apply_fault = false);
    assert_eq!(alice_client.sync_joined_conversations().await.unwrap(), 0);
    assert_eq!(
        WORLD.with(|c| c.borrow().acknowledgements.get(cid).copied()),
        Some(voice_row.seq)
    );
    assert!(
        WORLD.with(|c| {
            c.borrow()
                .space_records
                .keys()
                .filter(|(_, _, col, _)| col == "blue.catbird.partridge.batch")
                .count()
        }) >= 2
    );
    drop(alice_client);

    {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        db.write_tx(|tx| {
            let mut legacy = tx.get_message(img_mid)?.unwrap();
            legacy.sender_device_id = "legacy-device".into();
            legacy.group_id = vec![1, 2, 3];
            legacy.epoch += 1;
            tx.insert_message(&legacy)?;
            // One old row already received genuine archive evidence on a prior reindex.
            // The other has identical content but no independent local evidence.
            let mut voice = tx.get_message(voice_mid)?.unwrap();
            voice.sender_device_id = "stale-voice-device".into();
            tx.insert_message(&voice)?;
            tx.delete_labyrinth_state_key(&format!("native.message:{cid}:{voice_mid}"))?;
            // Many legacy rows can share sequence numbers. The old one-shot limit left
            // unverified history visible outside the first 100,000 rows.
            tx.exec_with_text_params(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100001)
                 INSERT INTO messages(message_id, conversation_id, group_id, epoch, seq, sender_did,
                     sender_device_id, plaintext_json, created_at_ms, is_own)
                 SELECT 'old-' || i, ?1, X'00', 1, 0, ?2, 'legacy-device', '{}', 0, 0 FROM n",
                &[(1, cid), (2, &alice)],
            )
            .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
            Ok(())
        })
        .unwrap();
    }

    let alice_client = open_client(&alice, alice_dev).await;
    let reindexed = alice_client
        .verify_and_reindex_history(cid.into())
        .await
        .unwrap();
    assert_eq!(reindexed, 2);
    let repaired: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(alice_client.list_messages(cid.into(), None, 10).unwrap())
            .unwrap();
    assert_eq!(repaired.len(), 2);
    let image = repaired
        .iter()
        .find(|row| row.message_id == img_mid)
        .unwrap();
    assert_eq!(image.sender_device_id, img_row.sender_device_id);
    assert_eq!(image.group_id, img_row.group_id);
    assert_eq!(image.epoch, img_row.epoch);
    let voice = repaired
        .iter()
        .find(|row| row.message_id == voice_mid)
        .unwrap();
    assert_eq!(voice.sender_device_id, voice_row.sender_device_id);
    WORLD.with(|c| {
        let mut world = c.borrow_mut();
        assert!(world.calls["com.atproto.sync.getBlocks"] >= 2);
        assert!(!world.calls.contains_key("com.atproto.sync.getRepo"));
        world.blocks_unsupported = true;
    });
    alice_client
        .verify_and_reindex_history(cid.into())
        .await
        .unwrap();
    WORLD.with(|c| {
        let mut world = c.borrow_mut();
        assert!(world.calls["com.atproto.sync.getRepo"] >= 1);
        world.blocks_unsupported = false;
    });
    let restored_msgs: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(alice_client.list_messages(cid.into(), None, 10).unwrap())
            .unwrap();
    assert_eq!(restored_msgs.len(), 2);

    let state_calls = WORLD.with(|cell| {
        let mut world = cell.borrow_mut();
        let count = world.calls["blue.catbird.chat.getConversationState"];
        world.convo_states.get_mut(cid).unwrap().account_deletions = (3..=103)
            .map(|seq| {
                json!({
                    "$type": "blue.catbird.chat.defs#accountDeletedEntry",
                    "entryId": "00000000-0000-4000-8000-0000000d04a1",
                    "conversationId": cid,
                    "seq": seq,
                    "deletedDid": bob,
                    "sequencerDid": SEQUENCER,
                    "sequencerAuthority": {},
                    "receivedAt": "2026-11-14T00:02:00.000Z",
                })
            })
            .collect();
        count
    });
    let deletion_error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .verify_and_reindex_history(cid.into())
            .await
            .expect_err("archive reindex must block on unverified listed deletion"),
    );
    assert_eq!(
        WORLD.with(|c| c.borrow().calls["blue.catbird.chat.getConversationState"]),
        state_calls + 2
    );
    assert!(
        deletion_error.contains("ArchiveDeletionUnverified"),
        "{deletion_error}"
    );
    WORLD.with(|cell| {
        cell.borrow_mut()
            .convo_states
            .get_mut(cid)
            .unwrap()
            .account_deletions
            .clear();
    });

    // 4. `leaveConversation` rules:
    //    (a) Sole active admin in multi-member group -> `LastAdminCannotLeave`.
    WORLD.with(|c| {
        let mut w = c.borrow_mut();
        let st = w.convo_states.get_mut(cid).unwrap();
        st.participants = vec![
            json!({"userDid": alice, "status": "active", "role": "admin", "leafCount": 1}),
            json!({"userDid": bob, "status": "active", "role": "member", "leafCount": 1}),
        ];
        st.leaves = vec![
            json!({"userDid": alice, "deviceId": alice_dev, "leafIndex": 0}),
            json!({"userDid": bob, "deviceId": bob_dev, "leafIndex": 1}),
        ];
    });
    let last_admin_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .leave_conversation(cid.into())
            .await
            .expect_err("sole admin must not strand active group"),
    );
    assert!(
        last_admin_err.contains("LastAdminCannotLeave"),
        "{last_admin_err}"
    );

    //    (b) Another active admin exists & Alice has 1 leaf -> `#leaveRequestBody`.
    drop(alice_client);
    {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        let two_admin_roster = json!({
            alice.clone(): { "status": "active", "role": "admin" },
            bob.clone(): { "status": "active", "role": "admin" },
        });
        db.write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(cid),
                &two_admin_roster.to_string(),
                1,
            )
        })
        .unwrap();
    }
    let alice_client = open_client(&alice, alice_dev).await;
    WORLD.with(|c| {
        let mut w = c.borrow_mut();
        let st = w.convo_states.get_mut(cid).unwrap();
        st.participants = vec![
            json!({"userDid": alice, "status": "active", "role": "admin", "leafCount": 1}),
            json!({"userDid": bob, "status": "active", "role": "admin", "leafCount": 1}),
        ];
    });
    let leave_req_out: LeaveConversationOutcome =
        serde_wasm_bindgen::from_value(alice_client.leave_conversation(cid.into()).await.unwrap())
            .unwrap();
    assert!(!leave_req_out.left_immediately);
    assert!(leave_req_out.leave_request_id.is_some());

    //    (c) Zero-leaf conversation -> `#zeroLeafLeaveBody` (`left_immediately == true`).
    let zero_cid = "00000000-0000-4000-8000-0000000c0402";
    let base_coords = WORLD.with(|c| c.borrow().convo_states[cid].coordinates.clone());
    let mut zero_coords = base_coords.clone();
    zero_coords["conversationId"] = json!(zero_cid);
    drop(alice_client);
    {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        let zero_roster = json!({
            alice.clone(): { "status": "active", "role": "member" },
            bob.clone(): { "status": "active", "role": "admin" },
        });
        db.write_tx(|tx| {
            tx.put_account_meta(
                &catbird_mls_web::security_policy::conversation_kind_key(zero_cid),
                "group",
                1,
            )?;
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(zero_cid),
                &zero_roster.to_string(),
                1,
            )?;
            tx.put_account_meta(
                &format!("conversation_coords:{zero_cid}"),
                &zero_coords.to_string(),
                1,
            )
        })
        .unwrap();
    }
    let alice_client = open_client(&alice, alice_dev).await;
    WORLD.with(|c| {
        let mut w = c.borrow_mut();
        w.convo_seq.insert(zero_cid.into(), 1);
        w.convo_states.insert(
            zero_cid.into(),
            ConversationFixtureState {
                kind: "group".into(),
                coordinates: zero_coords,
                participants: vec![
                    json!({"userDid": alice, "status": "active", "role": "member", "leafCount": 0}),
                    json!({"userDid": bob, "status": "active", "role": "admin", "leafCount": 1}),
                ],
                leaves: vec![json!({"userDid": bob, "deviceId": bob_dev})],
                pending_leave_requests: vec![],
                account_deletions: vec![],
            },
        );
    });
    let zero_out: LeaveConversationOutcome = serde_wasm_bindgen::from_value(
        alice_client
            .leave_conversation(zero_cid.into())
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(zero_out.left_immediately);

    //    (d) `direct` conversation -> `closeConversation` (`left_immediately == true`).
    let direct_cid = "00000000-0000-4000-8000-0000000c0403";
    let mut direct_coords = base_coords.clone();
    direct_coords["conversationId"] = json!(direct_cid);
    drop(alice_client);
    {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        let direct_roster = json!({
            alice.clone(): { "status": "active", "role": "member" },
            bob.clone(): { "status": "active", "role": "member" },
        });
        db.write_tx(|tx| {
            tx.put_account_meta(
                &catbird_mls_web::security_policy::conversation_kind_key(direct_cid),
                "direct",
                1,
            )?;
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(direct_cid),
                &direct_roster.to_string(),
                1,
            )?;
            tx.put_account_meta(
                &format!("conversation_coords:{direct_cid}"),
                &direct_coords.to_string(),
                1,
            )
        })
        .unwrap();
    }
    let alice_client = open_client(&alice, alice_dev).await;
    WORLD.with(|c| {
        let mut w = c.borrow_mut();
        w.convo_seq.insert(direct_cid.into(), 1);
        w.convo_states.insert(
            direct_cid.into(),
            ConversationFixtureState {
                kind: "direct".into(),
                coordinates: direct_coords,
                participants: vec![
                    json!({"userDid": alice, "status": "active", "role": "member"}),
                    json!({"userDid": bob, "status": "active", "role": "member"}),
                ],
                leaves: vec![],
                pending_leave_requests: vec![],
                account_deletions: vec![],
            },
        );
    });
    let direct_out: LeaveConversationOutcome = serde_wasm_bindgen::from_value(
        alice_client
            .leave_conversation(direct_cid.into())
            .await
            .unwrap(),
    )
    .unwrap();
    assert!(direct_out.left_immediately);

    //    (e) `fulfillPendingGroupLeaves`: add Bob's MLS leaf to Alice's group `cid`, persist a
    //        verified `VerifiedLeaveRequestRecord` for Bob, inject the pending leave request hint,
    //        and verify Alice fulfills it via `#leaveCommitFulfillmentBody`!
    drop(alice_client);
    add_bob_leaf_to_local_group(&alice, alice_dev, &bob, bob_dev, cid);
    let (prior_leave_snapshot, prior_leave_plaintext) = {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        stored_metadata_snapshot_and_plaintext(&db, cid)
    };
    let synced_coords = {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        let raw = db
            .backend()
            .get_account_meta(&format!("conversation_coords:{cid}"))
            .unwrap()
            .unwrap();
        let coords: Value = serde_json::from_str(&raw).unwrap();
        let bob_leave_req_id = "00000000-0000-4000-8000-0000000f0401";
        let verified_rec = catbird_mls_web::security_policy::VerifiedLeaveRequestRecord {
            conversation_id: cid.into(),
            leave_request_id: bob_leave_req_id.into(),
            requester_did: bob.clone(),
            prior: chat_wire::canonicalize_wire_coordinate(&coords, Some(cid)).unwrap(),
            seq: 5,
            cancelled: false,
            issued_at_ms: None,
        };
        let verified_roster = json!({
            alice.clone(): { "status": "active", "role": "admin" },
            bob.clone(): { "status": "active", "role": "member" },
        });
        db.write_tx(|tx| {
            if let Some(mut c) = tx.get_conversation(cid)? {
                let server_seq =
                    WORLD.with(|w| *w.borrow().convo_seq.get(cid).unwrap_or(&1)) as i64;
                c.last_seq = c.last_seq.max(server_seq);
                tx.upsert_conversation(&c)?;
            }
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(cid),
                &verified_roster.to_string(),
                1,
            )?;
            tx.put_account_meta(
                &catbird_mls_web::security_policy::verified_leave_request_key(
                    cid,
                    bob_leave_req_id,
                ),
                &serde_json::to_string(&verified_rec).unwrap(),
                1,
            )
        })
        .unwrap();
        coords
    };
    let mut alice_client = open_client(&alice, alice_dev).await;
    WORLD.with(|c| {
        let mut w = c.borrow_mut();
        let st = w.convo_states.get_mut(cid).unwrap();
        st.coordinates = synced_coords.clone();
        st.participants = vec![
            json!({"userDid": alice, "status": "active", "role": "admin", "leafCount": 1}),
            json!({"userDid": bob, "status": "active", "role": "member", "leafCount": 1}),
        ];
        st.leaves = vec![
            json!({"userDid": alice, "deviceId": alice_dev, "leafIndex": 0}),
            json!({"userDid": bob, "deviceId": bob_dev, "leafIndex": 1}),
        ];
        st.pending_leave_requests = vec![json!({
            "leaveRequestId": "00000000-0000-4000-8000-0000000f0401",
            "requesterDid": bob,
            "requesterDeviceId": bob_dev,
            "status": "pending",
            "prior": synced_coords,
            "requestedAt": "2026-11-14T00:03:00.000Z",
            "expiresAt": "2099-01-01T00:00:00.000Z",
        })];
    });
    let fulfilled = alice_client.fulfill_pending_group_leaves().await.unwrap();
    assert_eq!(fulfilled, 1);
    alice_client.close();
    let (carried_leave_snapshot, carried_leave_plaintext) = {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        stored_metadata_snapshot_and_plaintext(&db, cid)
    };
    assert_eq!(
        carried_leave_plaintext, prior_leave_plaintext,
        "leave Commit must carry exact metadata plaintext"
    );
    let mut preserved_envelope = carried_leave_snapshot.clone();
    for field in [
        "nonce",
        "ciphertext",
        "ciphertextSha256",
        "ciphertextSize",
        "coordinate",
    ] {
        preserved_envelope[field] = prior_leave_snapshot[field].clone();
    }
    assert_eq!(
        preserved_envelope, prior_leave_snapshot,
        "leave Commit changed metadata origin, author proof or envelope"
    );
    assert_ne!(
        carried_leave_snapshot["nonce"],
        prior_leave_snapshot["nonce"]
    );
    assert_eq!(
        chat_wire::json_bytes(&carried_leave_snapshot["ciphertext"])
            .unwrap()
            .len(),
        chat_wire::json_bytes(&prior_leave_snapshot["ciphertext"])
            .unwrap()
            .len(),
        "exact plaintext carry must preserve ciphertext length"
    );
    alice_client = open_client(&alice, alice_dev).await;

    // 5. `D-3` fail-closed `deleteAccountData`:
    //    Inject remote 500 error -> `deleteAccountData` MUST return `Err` AND preserve local OPFS!
    WORLD.with(|c| c.borrow_mut().delete_account_fault = true);
    assert!(
        alice_client.delete_account_data().await.is_err(),
        "D-3 remote delete failure must fail closed"
    );
    let preserved_convos: Vec<Value> =
        serde_wasm_bindgen::from_value(alice_client.list_conversations(None, 20).unwrap()).unwrap();
    assert!(
        !preserved_convos.is_empty(),
        "local OPFS conversations must survive when remote deleteAccountData fails (D-3)"
    );

    //    Lift fault -> `deleteAccountData` purges remote Space/PDS/DS state, sends keyProof +
    //    revocationProof CARv1 headers + publishes self-deletion deviceRevocation, AND wipes local OPFS!
    WORLD.with(|c| c.borrow_mut().delete_account_fault = false);
    alice_client.delete_account_data().await.unwrap();
    assert!(WORLD.with(|c| c.borrow().deleted_accounts.contains(&alice)));
    WORLD.with(|c| {
        let w = c.borrow();
        let rev = w
            .chat_device_revocations
            .get(&(alice.clone(), alice_dev.to_owned()))
            .expect("deleteAccountData must publish self-deletion deviceRevocation on PDS");
        assert!(
            rev.value["reason"]
                .as_str()
                .is_some_and(|r| r.starts_with("deleteAccountData:")),
            "unexpected revocation reason: {:?}",
            rev.value["reason"]
        );
        let (kp, rp) = w
            .deleted_account_proofs
            .get(&alice)
            .expect("deleteAccountData must attach CARv1 proofs");
        assert!(!kp.is_empty(), "keyProof header must be non-empty");
        assert!(!rp.is_empty(), "revocationProof header must be non-empty");
    });
    assert!(
        alice_client.list_conversations(None, 20).is_err(),
        "WasmMlsClient handle must be closed after deleteAccountData"
    );

    // 5b. Sibling-revoked device must fail closed on `deleteAccountData` BEFORE calling DS or wiping DB.
    let dave = make_did("wave2siblingrevokeddave");
    let dave_dev = "00000000-0000-4000-8000-000000000408";
    let mut dave_client = open_client(&dave, dave_dev).await;
    let _ = enroll(&dave_client).await;
    let _ = dave_client.enable_labyrinth_live().await.unwrap();
    WORLD.with(|c| {
        let rec = canonical_record(&json!({
            "$type": "blue.catbird.chat.deviceRevocation",
            "targetDeviceId": dave_dev,
            "actorDeviceId": "00000000-0000-4000-8000-000000000499",
            "signerPublicKey": { "$bytes": STANDARD.encode([0x11u8; 32]) },
            "signature": { "$bytes": STANDARD.encode([0x22u8; 64]) },
            "algorithm": "ed25519",
            "createdAt": "2026-11-16T00:00:00.000Z",
            "reason": "revoked_by_sibling",
        }))
        .unwrap();
        c.borrow_mut()
            .chat_device_revocations
            .insert((dave.clone(), dave_dev.to_owned()), rec);
    });
    assert!(
        dave_client.delete_account_data().await.is_err(),
        "sibling-revoked device must fail closed on deleteAccountData"
    );
    assert!(
        !WORLD.with(|c| c.borrow().deleted_accounts.contains(&dave)),
        "sibling-revoked device must abort BEFORE calling deleteAccountData on DS"
    );
    assert!(
        dave_client.list_conversations(None, 20).is_ok(),
        "sibling-revoked device must keep local OPFS intact"
    );
    drop(dave_client);
    {
        let db = SqliteConn::open(&db_path_for(&dave, dave_dev), &"ab".repeat(32)).unwrap();
        assert!(
            db.get_account_meta("delete_account_retry_state")
                .unwrap()
                .is_none(),
            "sibling-revoked device must not persist delete_account_retry_state"
        );
    }
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&dave, dave_dev));

    // 6. `retireCurrentDevice`: wipes local OPFS and publishes append-only PDS `chat.deviceRevocation` without deleting account.
    let carol = make_did("wave2retirecarol");
    let carol_dev = "00000000-0000-4000-8000-000000000409";
    let mut carol_client = open_client(&carol, carol_dev).await;
    let _ = enroll(&carol_client).await;
    let _ = carol_client.enable_labyrinth_live().await.unwrap();
    carol_client.retire_current_device().await.unwrap();
    assert!(!WORLD.with(|c| c.borrow().deleted_accounts.contains(&carol)));
    assert!(WORLD.with(|c| {
        c.borrow()
            .chat_devices
            .contains_key(&(carol.clone(), carol_dev.to_owned()))
    }));
    assert!(WORLD.with(|c| {
        c.borrow()
            .chat_device_revocations
            .contains_key(&(carol.clone(), carol_dev.to_owned()))
    }));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&bob, bob_dev));
}

fn stored_metadata_snapshot_and_plaintext(
    db: &WasmAccountDb<Rc<SqliteConn>>,
    cid: &str,
) -> (Value, Vec<u8>) {
    let snapshot: Value = serde_json::from_str(
        &db.backend()
            .get_account_meta(&format!("metadata_snapshot_json:{cid}"))
            .unwrap()
            .expect("metadata snapshot"),
    )
    .unwrap();
    let convo = db.backend().get_conversation(cid).unwrap().unwrap();
    let provider = db.openmls_provider().unwrap();
    let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
        .unwrap()
        .unwrap();
    let epoch = snapshot["coordinate"]["epoch"].as_u64().unwrap();
    assert_eq!(group.epoch().as_u64(), epoch);
    let version = snapshot["metadataVersion"].as_u64().unwrap();
    let nonce: [u8; 12] = chat_wire::json_bytes(&snapshot["nonce"])
        .unwrap()
        .try_into()
        .unwrap();
    let ciphertext = chat_wire::json_bytes(&snapshot["ciphertext"]).unwrap();
    let key = derive_metadata_key_from_group(
        &mut group,
        provider.crypto(),
        provider.storage(),
        &convo.group_id,
        epoch,
    )
    .unwrap();
    let plaintext = decrypt_metadata_snapshot_plaintext(
        &key,
        &convo.group_id,
        epoch,
        version,
        &nonce,
        &ciphertext,
    )
    .unwrap();
    (snapshot, plaintext)
}

fn add_bob_leaf_to_local_group(alice: &str, alice_dev: &str, bob: &str, bob_dev: &str, cid: &str) {
    let bob_signer: SignatureKeyPair = {
        let bob_db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(bob, bob_dev), &"ab".repeat(32)).unwrap(),
        ));
        let raw = bob_db
            .backend()
            .get_labyrinth_state("device_signer_json")
            .unwrap()
            .unwrap();
        serde_json::from_slice(&raw).unwrap()
    };
    let db = WasmAccountDb::new(Rc::new(
        SqliteConn::open(&db_path_for(alice, alice_dev), &"ab".repeat(32)).unwrap(),
    ));
    let (prior_snapshot, prior_plaintext) = stored_metadata_snapshot_and_plaintext(&db, cid);
    db.write_tx(|tx| {
        let signer_raw = tx.get_labyrinth_state("device_signer_json")?.unwrap();
        let alice_signer: SignatureKeyPair = serde_json::from_slice(&signer_raw).unwrap();
        let mut convo = tx.get_conversation(cid)?.unwrap();
        let provider = db.openmls_provider()?;

        // Build a KeyPackage using Bob's enrolled device signer so PDS/DS leaf checks match.
        let bob_cred = CredentialWithKey {
            credential: BasicCredential::new(format!("{bob}#{bob_dev}").into_bytes()).into(),
            signature_key: bob_signer.public().into(),
        };
        let now_s = (js_sys::Date::now().max(0.0) as u64) / 1000;
        let caps = Capabilities::new(
            Some(&[ProtocolVersion::Mls10]),
            Some(&[CIPHERSUITE]),
            Some(&[]),
            Some(&[]),
            Some(&[CredentialType::Basic]),
        );
        let kp_bundle = KeyPackage::builder()
            .key_package_lifetime(Lifetime::init(
                now_s.saturating_sub(60),
                now_s + 86_400 * 10,
            ))
            .leaf_node_capabilities(caps)
            .build(CIPHERSUITE, &provider, &bob_signer, bob_cred)
            .unwrap();
        let kp_in = KeyPackageIn::tls_deserialize_exact(
            kp_bundle.key_package().tls_serialize_detached().unwrap(),
        )
        .unwrap();
        let kp = kp_in
            .validate(provider.crypto(), ProtocolVersion::Mls10)
            .unwrap();

        let mut group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
            .unwrap()
            .unwrap();
        let _ = group.add_members(&provider, &alice_signer, &[kp]).unwrap();
        group.merge_pending_commit(&provider).unwrap();

        let next_epoch = group.epoch().as_u64();
        let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(&group, &provider)?;
        let metadata_version = prior_snapshot["metadataVersion"].as_u64().unwrap();
        let metadata_key = derive_metadata_key_from_group(
            &mut group,
            provider.crypto(),
            provider.storage(),
            &convo.group_id,
            next_epoch,
        )
        .unwrap();
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce).unwrap();
        let previous_nonce = chat_wire::json_bytes(&prior_snapshot["nonce"]).unwrap();
        assert_ne!(previous_nonce.as_slice(), nonce.as_slice());
        let ciphertext = encrypt_metadata_snapshot_plaintext_with_nonce(
            &metadata_key,
            &convo.group_id,
            next_epoch,
            metadata_version,
            &nonce,
            &prior_plaintext,
        )
        .unwrap();
        assert_eq!(
            ciphertext.len(),
            chat_wire::json_bytes(&prior_snapshot["ciphertext"])
                .unwrap()
                .len()
        );
        let mut next_snapshot = prior_snapshot.clone();
        next_snapshot["ciphertext"] = json!({ "$bytes": STANDARD.encode(&ciphertext) });
        next_snapshot["ciphertextSha256"] = json!(STANDARD.encode(Sha256::digest(&ciphertext)));
        next_snapshot["ciphertextSize"] = json!(ciphertext.len());
        next_snapshot["nonce"] = json!({ "$bytes": STANDARD.encode(nonce) });
        let coordinate = next_snapshot["coordinate"].as_object_mut().unwrap();
        coordinate.insert(
            "conversationId".into(),
            json!(STANDARD.encode(uuid::Uuid::parse_str(cid).unwrap().as_bytes())),
        );
        coordinate.insert("generation".into(), json!(0));
        coordinate.insert("epoch".into(), json!(next_epoch));
        coordinate.insert(
            "groupId".into(),
            json!({ "$bytes": STANDARD.encode(&convo.group_id) }),
        );
        coordinate.insert(
            "groupContextHash".into(),
            json!({ "$bytes": STANDARD.encode(gch) }),
        );
        coordinate.insert(
            "confirmationTag".into(),
            json!({ "$bytes": STANDARD.encode(&ctag) }),
        );
        convo.epoch = next_epoch as i64;
        tx.upsert_conversation(&convo)?;
        let coords = json!({
            "conversationId": cid,
            "generation": 0,
            "stateVersion": 2,
            "groupId": { "$bytes": STANDARD.encode(&convo.group_id) },
            "epoch": next_epoch,
            "groupContextHash": { "$bytes": STANDARD.encode(gch) },
            "confirmationTag": { "$bytes": STANDARD.encode(&ctag) },
            "lifecycle": "active",
        });
        tx.put_account_meta(
            &format!("metadata_snapshot_json:{cid}"),
            &next_snapshot.to_string(),
            1,
        )?;
        tx.put_account_meta(
            &format!("conversation_coords:{cid}"),
            &serde_json::to_string(&coords).unwrap(),
            1,
        )
    })
    .unwrap();
}

/// Restore-then-sync regression test for media whose sanitized display differs from the original
/// authenticated archive frame: `verify_and_reindex_history` must store sanitized display JSON in
/// `messages`, preserve the unmodified canonical source bytes in `labyrinth_frame_json`, retain
/// the matching sanitized display value in `WasmArchiveEvidence.plaintext_json`, and allow the
/// subsequent live `sync()` cached-entry replay to succeed without an `I13` binding mismatch.
#[wasm_bindgen_test]
async fn restore_then_sync_replays_sanitized_media_without_binding_mismatch() {
    let _fx = install_fixture();
    let alice = make_did("wave2restoresynca");
    let bob = make_did("wave2restoresyncb");
    let alice_dev = "00000000-0000-4000-8000-000000000451";
    let bob_dev = "00000000-0000-4000-8000-000000000452";

    let bob_client = open_client(&bob, bob_dev).await;
    let _ = enroll(&bob_client).await;
    let _ = bob_client.enable_labyrinth_live().await.unwrap();
    drop(bob_client);

    let alice_client = open_client(&alice, alice_dev).await;
    let _ = enroll(&alice_client).await;
    let _ = alice_client.enable_labyrinth_live().await.unwrap();

    let cid = "00000000-0000-4000-8000-0000000c0451";
    let peers_js = serde_wasm_bindgen::to_value(&vec![bob.clone()]).unwrap();
    let _ = alice_client
        .create_group(
            cid.into(),
            SEQUENCER.into(),
            peers_js,
            Some("Restore-then-sync sanitized media".into()),
            None,
        )
        .await
        .unwrap();

    // Send a canonical audio media payload containing an unsafe `data:` blob_id and disallowed
    // `text/html` MIME type so inbound sanitization changes the display JSON relative to the
    // authenticated archive frame bytes.
    let crafted_embed = catbird_mls::payload_types::MLSEmbedData::audio(
        catbird_mls::payload_types::MLSAudioEmbed {
            blob_id: "data:text/html,<script>alert(1)</script>".into(),
            key: vec![0x11; 32],
            iv: vec![0x22; 12],
            sha256: "aa".repeat(32),
            content_type: "text/html".into(),
            size: 42,
            duration_ms: 1_500,
            waveform: vec![0.2, 0.8],
            transcript: Some("crafted voice".into()),
        },
    )
    .unwrap();
    let crafted_payload = MLSMessagePayload::text_with_embed("crafted media", crafted_embed);
    let crafted_json = serde_json::to_string(&crafted_payload).unwrap();

    let mid = "00000000-0000-4000-8000-0000000d0451";
    let sent_row: MessageRow = serde_wasm_bindgen::from_value(
        alice_client
            .send_message(cid.into(), mid.into(), crafted_json.clone())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sent_row.seq, 2);

    // Flush the archived batch to Space so `verify_and_reindex_history` can restore it.
    assert_eq!(alice_client.sync_joined_conversations().await.unwrap(), 0);
    drop(alice_client);

    // Simulate a device that has not yet synced seq 2 and has no local copy of `mid`,
    // then restores from the archive before live sync replays seq 2.
    {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        db.write_tx(|tx| {
            tx.exec_with_text_params("DELETE FROM messages WHERE message_id = ?1", &[(1, mid)])
                .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
            tx.delete_labyrinth_state_key(&format!("native.message:{cid}:{mid}"))?;
            let mut convo = tx.get_conversation(cid)?.unwrap();
            convo.last_seq = 1;
            tx.upsert_conversation(&convo)
        })
        .unwrap();
    }

    let alice_client = open_client(&alice, alice_dev).await;
    let reindexed = alice_client
        .verify_and_reindex_history(cid.into())
        .await
        .unwrap();
    assert_eq!(reindexed, 1);

    let restored_msgs: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(alice_client.list_messages(cid.into(), None, 10).unwrap())
            .unwrap();
    assert_eq!(restored_msgs.len(), 1);
    assert_eq!(restored_msgs[0].message_id, mid);
    let restored_val: Value = serde_json::from_str(&restored_msgs[0].plaintext_json).unwrap();
    assert_eq!(restored_val["embed"]["data"]["blob_id"], "");
    assert_eq!(restored_val["embed"]["data"]["content_type"], "audio/mp4");
    drop(alice_client);

    // Verify retained archive evidence keeps the unmodified authenticated source bytes alongside
    // the matching sanitized display value.
    let expected_sanitized = {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        let raw = db
            .backend()
            .get_labyrinth_state(&format!("native.message:{cid}:{mid}"))
            .unwrap()
            .expect("restored archive evidence");
        let evidence: Value = serde_json::from_slice(&raw).unwrap();
        let source_frame = evidence["labyrinth_frame_json"].as_str().unwrap();
        let expected_sanitized =
            catbird_mls_web::security_policy::sanitize_inbound_media_embed_json(source_frame)
                .into_owned();
        assert_ne!(
            source_frame, expected_sanitized,
            "test fixture must exercise a media frame whose sanitized display differs from raw source"
        );
        assert_eq!(restored_msgs[0].plaintext_json, expected_sanitized);
        assert_eq!(
            evidence["plaintext_json"].as_str(),
            Some(expected_sanitized.as_str())
        );
        let source_val: Value = serde_json::from_str(source_frame).unwrap();
        assert_eq!(
            source_val["embed"]["data"]["blob_id"],
            "data:text/html,<script>alert(1)</script>"
        );
        assert_eq!(source_val["embed"]["data"]["content_type"], "text/html");
        expected_sanitized
    };

    // Live sync replays the already-restored seq 2 entry through cached-entry verification
    // (`wasm_client_sync.rs`); it must succeed without an `I13` binding mismatch and advance
    // `last_seq` to 2 while preserving the sanitized display JSON.
    let alice_client = open_client(&alice, alice_dev).await;
    alice_client.sync().await.unwrap();
    let synced_msgs: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(alice_client.list_messages(cid.into(), None, 10).unwrap())
            .unwrap();
    assert_eq!(synced_msgs.len(), 1);
    assert_eq!(synced_msgs[0].plaintext_json, expected_sanitized);
    drop(alice_client);

    {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        let convo = db.backend().get_conversation(cid).unwrap().unwrap();
        assert_eq!(convo.last_seq, 2);
    }

    let _ = SqliteConn::delete_opfs_database(&db_path_for(&alice, alice_dev));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&bob, bob_dev));
}

#[wasm_bindgen_test]
async fn leave_and_close_decisions_are_gated_on_verified_local_state_and_receipts() {
    let _fx = install_fixture();
    let alice = make_did("leavegatealice");
    let bob = make_did("leavegatebob");
    let alice_dev = "00000000-0000-4000-8000-0000000a0901";
    let bob_dev = "00000000-0000-4000-8000-0000000b0901";

    let bob_client = open_client(&bob, bob_dev).await;
    enroll(&bob_client).await;
    drop(bob_client);
    let bob_signer: SignatureKeyPair = {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&bob, bob_dev), &"ab".repeat(32)).unwrap(),
        ));
        let raw = db
            .backend()
            .get_labyrinth_state("device_signer_json")
            .unwrap()
            .unwrap();
        serde_json::from_slice(&raw).unwrap()
    };

    let alice_client = open_client(&alice, alice_dev).await;
    enroll(&alice_client).await;

    let cid = "00000000-0000-4000-8000-0000000c0901".to_owned();
    let peers_js = serde_wasm_bindgen::to_value(&vec![bob.clone()]).unwrap();
    let _ = alice_client
        .create_group(
            cid.clone(),
            SEQUENCER.into(),
            peers_js,
            Some("Leave Gate Group".into()),
            None,
        )
        .await
        .unwrap();
    drop(alice_client);
    add_bob_leaf_to_local_group(&alice, alice_dev, &bob, bob_dev, &cid);

    let synced_coords: Value = {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        let roster = json!({
            alice.clone(): { "status": "active", "role": "admin" },
            bob.clone(): { "status": "active", "role": "member" },
        });
        db.write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(&cid),
                &roster.to_string(),
                1,
            )
        })
        .unwrap();
        let raw = db
            .backend()
            .get_account_meta(&format!("conversation_coords:{cid}"))
            .unwrap()
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    };

    let alice_client = open_client(&alice, alice_dev).await;

    // 1. Unverified `pendingLeaveRequests` item in `getConversationState` -> returns 0 and submits 0 commits.
    let spoofed_req_id = "00000000-0000-4000-8000-0000000f0901";
    let transitions_before = WORLD.with(|c| {
        let mut w = c.borrow_mut();
        let st = w.convo_states.get_mut(&cid).unwrap();
        st.coordinates = synced_coords.clone();
        st.pending_leave_requests = vec![json!({
            "leaveRequestId": spoofed_req_id,
            "requesterDid": bob,
            "requesterDeviceId": bob_dev,
            "status": "pending",
            "prior": synced_coords,
            "requestedAt": "2026-11-14T00:03:00.000Z",
            "expiresAt": "2099-01-01T00:00:00.000Z",
        })];
        *w.calls
            .get("blue.catbird.chat.submitTransition")
            .unwrap_or(&0)
    });
    assert_eq!(
        alice_client.fulfill_pending_group_leaves().await.unwrap(),
        0,
        "unverified pendingLeaveRequests item must be skipped"
    );
    assert_eq!(
        WORLD.with(|c| *c
            .borrow()
            .calls
            .get("blue.catbird.chat.submitTransition")
            .unwrap_or(&0)),
        transitions_before,
        "spoofed pending leave must submit zero commits"
    );

    // 2. Cancelled local `VerifiedLeaveRequestRecord` -> skipped (`0` commits).
    drop(alice_client);
    {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        let cancelled_rec = catbird_mls_web::security_policy::VerifiedLeaveRequestRecord {
            conversation_id: cid.clone(),
            leave_request_id: spoofed_req_id.into(),
            requester_did: bob.clone(),
            prior: chat_wire::canonicalize_wire_coordinate(&synced_coords, Some(&cid)).unwrap(),
            seq: 5,
            cancelled: true,
            issued_at_ms: None,
        };
        db.write_tx(|tx| {
            tx.put_account_meta(
                &catbird_mls_web::security_policy::verified_leave_request_key(&cid, spoofed_req_id),
                &serde_json::to_string(&cancelled_rec).unwrap(),
                1,
            )
        })
        .unwrap();
    }
    let alice_client = open_client(&alice, alice_dev).await;
    assert_eq!(
        alice_client.fulfill_pending_group_leaves().await.unwrap(),
        0,
        "cancelled VerifiedLeaveRequestRecord must be skipped"
    );

    // 3. Verified `leaveRequestEntry` resolved via `getEntries` fallback (not in local store)
    //    allows fulfillment!
    let verified_req_id = "00000000-0000-4000-8000-0000000f0902";
    let bob_leave_body = json!({
        "$type": "blue.catbird.chat.defs#leaveRequestBody",
        "signatureDomain": "CATBIRD-CHAT-LEAVE-REQUEST\0",
        "leaveRequestId": verified_req_id,
        "idempotencyKey": verified_req_id,
        "actorDid": bob,
        "actorDeviceId": bob_dev,
        "keyId": catbird_mls::canonical_transport::derive_key_id(bob_signer.public()),
        "authGeneration": 1,
        "prior": synced_coords,
        "signedAt": "2026-11-14T00:04:00.000Z",
    });
    let bob_prepared = chat_wire::sign_clean_chat_mutation(
        &bob,
        bob_dev,
        Some(1),
        catbird_mls::canonical_transport::CanonicalOperation::RequestLeave,
        &bob_leave_body,
        &bob_signer,
    )
    .unwrap();
    let bob_wire: Value = serde_json::from_slice(bob_prepared.body.as_deref().unwrap()).unwrap();
    let bob_entry_seq = 6u64;
    let bob_leave_entry = json!({
        "$type": "blue.catbird.chat.defs#leaveRequestEntry",
        "entryId": verified_req_id,
        "conversationId": cid,
        "seq": bob_entry_seq,
        "signedRequest": bob_wire["signedRequest"],
        "receivedAt": "2026-11-14T00:04:00.000Z",
        "sequencerReceipt": mint_i13_receipt(
            &bob_wire["signedRequest"]["body"],
            bob_entry_seq,
            Some(verified_req_id),
            true,
        ),
    });
    WORLD.with(|c| {
        let mut w = c.borrow_mut();
        w.convo_entries
            .entry(cid.clone())
            .or_default()
            .push(bob_leave_entry);
        let st = w.convo_states.get_mut(&cid).unwrap();
        st.pending_leave_requests = vec![json!({
            "leaveRequestId": verified_req_id,
            "requesterDid": bob,
            "requesterDeviceId": bob_dev,
            "status": "pending",
            "prior": synced_coords,
            "requestedAt": "2026-11-14T00:04:00.000Z",
            "expiresAt": "2099-01-01T00:00:00.000Z",
        })];
    });
    assert_eq!(
        alice_client.fulfill_pending_group_leaves().await.unwrap(),
        1,
        "verified leaveRequestEntry resolved via getEntries fallback must fulfill"
    );

    // 4. Spoofed `getConversationState` claiming `direct`, `superseded`, solo-admin, and fake
    //    pendingLeaveRequest on a verified multi-member group NEVER calls `closeConversation` or
    //    `apply_terminal_close`, and submits a real `#leaveRequestBody`.
    let cid2 = "00000000-0000-4000-8000-0000000c0902".to_owned();
    let peers2_js = serde_wasm_bindgen::to_value(&vec![bob.clone()]).unwrap();
    let _ = alice_client
        .create_group(
            cid2.clone(),
            SEQUENCER.into(),
            peers2_js,
            Some("Spoofed State Group".into()),
            None,
        )
        .await
        .unwrap();
    drop(alice_client);
    let cid2_coords: Value = {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        let two_admins = json!({
            alice.clone(): { "status": "active", "role": "admin" },
            bob.clone(): { "status": "active", "role": "admin" },
        });
        db.write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(&cid2),
                &two_admins.to_string(),
                1,
            )
        })
        .unwrap();
        let raw = db
            .backend()
            .get_account_meta(&format!("conversation_coords:{cid2}"))
            .unwrap()
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    };
    let alice_client = open_client(&alice, alice_dev).await;
    let fake_existing_id = "00000000-0000-4000-8000-0000000f0999";
    let close_calls_before = WORLD.with(|c| {
        let mut w = c.borrow_mut();
        let st = w.convo_states.get_mut(&cid2).unwrap();
        st.kind = "direct".into();
        st.coordinates["lifecycle"] = json!("superseded");
        st.participants =
            vec![json!({"userDid": alice, "status": "active", "role": "admin", "leafCount": 0})];
        st.pending_leave_requests = vec![json!({
            "leaveRequestId": fake_existing_id,
            "requesterDid": alice,
            "requesterDeviceId": alice_dev,
            "status": "pending",
            "prior": cid2_coords,
            "requestedAt": "2026-11-14T00:05:00.000Z",
            "expiresAt": "2099-01-01T00:00:00.000Z",
        })];
        *w.calls
            .get("blue.catbird.chat.closeConversation")
            .unwrap_or(&0)
    });
    let spoofed_out: LeaveConversationOutcome = serde_wasm_bindgen::from_value(
        alice_client.leave_conversation(cid2.clone()).await.unwrap(),
    )
    .unwrap();
    assert!(!spoofed_out.left_immediately);
    let real_leave_id = spoofed_out
        .leave_request_id
        .expect("must submit a fresh verified leaveRequestBody");
    assert_ne!(
        real_leave_id, fake_existing_id,
        "unverified pendingLeaveRequests id must not be accepted"
    );
    assert_eq!(
        WORLD.with(|c| *c
            .borrow()
            .calls
            .get("blue.catbird.chat.closeConversation")
            .unwrap_or(&0)),
        close_calls_before,
        "spoofed getConversationState must never invoke closeConversation"
    );

    // 5. Missing verified local state runs `getEntries` sync first and refuses close if unavailable.
    let unverified_cid = "00000000-0000-4000-8000-0000000c0999".to_owned();
    let peers_unverified = serde_wasm_bindgen::to_value(&vec![bob.clone()]).unwrap();
    let _ = alice_client
        .create_group(
            unverified_cid.clone(),
            SEQUENCER.into(),
            peers_unverified,
            Some("Unverified State Group".into()),
            None,
        )
        .await
        .unwrap();
    drop(alice_client);
    {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        db.write_tx(|tx| {
            tx.delete_account_meta(&catbird_mls_web::security_policy::conversation_kind_key(
                &unverified_cid,
            ))?;
            tx.delete_account_meta(&chat_wire::conversation_roster_key(&unverified_cid))
        })
        .unwrap();
    }
    let alice_client = open_client(&alice, alice_dev).await;
    let (get_entries_before, close_before_unverified) = WORLD.with(|c| {
        let mut w = c.borrow_mut();
        if let Some(st) = w.convo_states.get_mut(&unverified_cid) {
            st.kind = "direct".into();
            st.participants = vec![json!({"userDid": alice, "status": "active", "role": "admin"})];
        }
        (
            *w.calls.get("blue.catbird.chat.getEntries").unwrap_or(&0),
            *w.calls
                .get("blue.catbird.chat.closeConversation")
                .unwrap_or(&0),
        )
    });
    assert!(
        alice_client
            .leave_conversation(unverified_cid)
            .await
            .is_err(),
        "missing verified local state must refuse leave/close"
    );
    assert!(
        WORLD.with(|c| *c
            .borrow()
            .calls
            .get("blue.catbird.chat.getEntries")
            .unwrap_or(&0))
            > get_entries_before,
        "missing verified local state must run verified getEntries sync first"
    );
    assert_eq!(
        WORLD.with(|c| *c
            .borrow()
            .calls
            .get("blue.catbird.chat.closeConversation")
            .unwrap_or(&0)),
        close_before_unverified,
        "missing verified local state must never call closeConversation"
    );

    // 6. `#leaveRequestBody` and `#zeroLeafLeaveBody` fail with `Cryptography` on missing,
    //    mismatched, or unreceipted `entry`.
    let cid3 = "00000000-0000-4000-8000-0000000c0904".to_owned();
    let peers3_js = serde_wasm_bindgen::to_value(&vec![bob.clone()]).unwrap();
    let _ = alice_client
        .create_group(
            cid3.clone(),
            SEQUENCER.into(),
            peers3_js,
            Some("Receipt Check Group".into()),
            None,
        )
        .await
        .unwrap();
    let zero_cid3 = "00000000-0000-4000-8000-0000000c0903";
    drop(alice_client);
    {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, alice_dev), &"ab".repeat(32)).unwrap(),
        ));
        let two_admins = json!({
            alice.clone(): { "status": "active", "role": "admin" },
            bob.clone(): { "status": "active", "role": "admin" },
        });
        let mut zero_coords = cid2_coords.clone();
        zero_coords["conversationId"] = json!(zero_cid3);
        db.write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(&cid3),
                &two_admins.to_string(),
                1,
            )?;
            tx.put_account_meta(
                &catbird_mls_web::security_policy::conversation_kind_key(zero_cid3),
                "group",
                1,
            )?;
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(zero_cid3),
                &two_admins.to_string(),
                1,
            )?;
            tx.put_account_meta(
                &format!("conversation_coords:{zero_cid3}"),
                &zero_coords.to_string(),
                1,
            )
        })
        .unwrap();
    }
    let alice_client = open_client(&alice, alice_dev).await;
    for fault in [
        "missing_entry",
        "missing_receipt",
        "mismatched_entry",
        "mismatched_prior",
    ] {
        WORLD.with(|c| c.borrow_mut().request_leave_fault = Some(fault));
        let durable_err = catbird_mls_web::wasm_error::js_error_diagnostic(
            &alice_client
                .leave_conversation(cid3.clone())
                .await
                .expect_err(&format!("durable leave must reject fault `{fault}`")),
        );
        assert!(
            durable_err.contains("Crypto")
                || durable_err.contains("unverified")
                || durable_err.contains("I13"),
            "durable leave fault `{fault}` must fail with Cryptography: {durable_err}"
        );
        let zero_err = catbird_mls_web::wasm_error::js_error_diagnostic(
            &alice_client
                .leave_conversation(zero_cid3.into())
                .await
                .expect_err(&format!("zero-leaf leave must reject fault `{fault}`")),
        );
        assert!(
            zero_err.contains("Crypto")
                || zero_err.contains("unverified")
                || zero_err.contains("I13"),
            "zero-leaf leave fault `{fault}` must fail with Cryptography: {zero_err}"
        );
    }
    WORLD.with(|c| c.borrow_mut().request_leave_fault = None);

    // 7. Legitimate solo-admin 1-member group close succeeds via verified local state.
    let solo_close_before = WORLD.with(|c| {
        *c.borrow()
            .calls
            .get("blue.catbird.chat.closeConversation")
            .unwrap_or(&0)
    });
    let solo_out: LeaveConversationOutcome =
        serde_wasm_bindgen::from_value(alice_client.leave_conversation(cid.clone()).await.unwrap())
            .unwrap();
    assert!(solo_out.left_immediately);
    assert_eq!(
        WORLD.with(|c| *c
            .borrow()
            .calls
            .get("blue.catbird.chat.closeConversation")
            .unwrap_or(&0)),
        solo_close_before + 1,
        "legitimate solo-admin 1-member group must close via closeConversation"
    );
}

/// Browser coverage for `restoreArchivedConversations` and `restoreConversationFromOwnerMailbox`:
/// 1. `pending_approval` gating returns an actionable approval error and skips `sync`.
/// 2. Restoring a previously absent conversation (both via automatic post-recovery restore and
///    explicit `restoreArchivedConversations`) materializes local `ConversationRow` metadata and
///    decrypts archived messages.
/// 3. Existing local messages are preserved additively while missing archived messages are restored.
/// 4. Retrying both single-conversation and account-wide restore is idempotent (0 newly restored,
///    no duplicate rows).
#[wasm_bindgen_test]
async fn owner_mailbox_archive_restore_covers_pending_approval_absent_convo_preservation_and_idempotent_retry(
) {
    use catbird_mls::storage::ConversationRow;
    use catbird_mls_web::protocol::LabyrinthArchiveRestoreSummary;

    let _fx = install_fixture();
    let alice = make_did("wave2restorealice");
    let bob = make_did("wave2restorebob");
    let dev1_id = "00000000-0000-4000-8000-000000000501";
    let dev2_id = "00000000-0000-4000-8000-000000000502";
    let bob_dev = "00000000-0000-4000-8000-000000000503";

    // Enroll Bob and enable Labyrinth so Alice's archive MEKs include Bob.
    let bob_client = open_client(&bob, bob_dev).await;
    let _ = enroll(&bob_client).await;
    let _ = bob_client.enable_labyrinth_live().await.unwrap();
    drop(bob_client);

    // 1. Alice's primary device enrolls, enables Labyrinth, creates a recovery code, creates `cid1`,
    //    sends two messages, flushes them to the conversation Space, and records a read state so
    //    `OwnerMailbox` advertises `cid1`.
    let dev1 = open_client(&alice, dev1_id).await;
    let _ = enroll(&dev1).await;
    let _ = dev1.enable_labyrinth_live().await.unwrap();
    let recovery_code = dev1.create_recovery_code_live().await.unwrap();

    let cid1 = "00000000-0000-4000-8000-0000000c0501";
    let mid1 = "00000000-0000-4000-8000-0000000d0501";
    let mid2 = "00000000-0000-4000-8000-0000000d0502";
    let peers_js = serde_wasm_bindgen::to_value(&vec![bob.clone()]).unwrap();
    let _ = dev1
        .create_group(
            cid1.into(),
            SEQUENCER.into(),
            peers_js.clone(),
            Some("Archive Restore Group 1".into()),
            None,
        )
        .await
        .unwrap();
    let _ = dev1
        .send_message(cid1.into(), mid1.into(), "first archived message".into())
        .await
        .unwrap();
    let _ = dev1
        .send_message(cid1.into(), mid2.into(), "second archived message".into())
        .await
        .unwrap();
    let _ = dev1.flush_labyrinth_queue().await.unwrap();
    let _ = dev1.advance_read_state(cid1.into(), 2).await.unwrap();

    // 2. Pending approval gating: `dev2` enrolls as `pending_approval` with an empty local DB.
    //    `restoreArchivedConversations` must surface the actionable approval error, skip `sync`,
    //    and report zero restored conversations/messages.
    let dev2 = open_client(&alice, dev2_id).await;
    let _ = enroll(&dev2).await;
    assert!(
        dev2.is_device_pending_approval().unwrap(),
        "second device must enter pending_approval"
    );
    let get_convos_before = device_call_count("blue.catbird.chat.getConversations", dev2_id);
    let pending_summary: LabyrinthArchiveRestoreSummary =
        serde_wasm_bindgen::from_value(dev2.restore_archived_conversations().await.unwrap())
            .unwrap();
    assert!(dev2.is_device_pending_approval().unwrap());
    assert_eq!(pending_summary.conversations_discovered, 0);
    assert_eq!(pending_summary.conversations_restored, 0);
    assert_eq!(pending_summary.messages_restored, 0);
    assert!(
        pending_summary
            .errors
            .iter()
            .any(|err| err.contains("waiting for approval") && err.contains(dev2_id)),
        "pending_approval restore must report actionable approval error: {:?}",
        pending_summary.errors
    );
    assert_eq!(
        device_call_count("blue.catbird.chat.getConversations", dev2_id),
        get_convos_before,
        "pending_approval restore must not run live sync"
    );

    // 3. Recovery promotes `dev2` to active and automatically restores the previously absent
    //    conversation `cid1` (materializing `ConversationRow` + both archived messages).
    let _ = dev2
        .restore_with_recovery_code_live(recovery_code)
        .await
        .unwrap();
    assert!(
        !dev2.is_device_pending_approval().unwrap(),
        "recovery must promote pending_approval device"
    );
    let convos_after_recovery: Vec<ConversationRow> =
        serde_wasm_bindgen::from_value(dev2.list_conversations(None, 50).unwrap()).unwrap();
    assert!(
        convos_after_recovery
            .iter()
            .any(|c| c.conversation_id == cid1),
        "previously absent conversation {cid1} must be materialized locally after recovery"
    );
    let msgs_after_recovery: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(dev2.list_messages(cid1.into(), None, 50).unwrap()).unwrap();
    assert_eq!(msgs_after_recovery.len(), 2);
    let texts: BTreeMap<String, String> = msgs_after_recovery
        .iter()
        .map(|row| {
            let payload = MLSMessagePayload::decode(row.plaintext_json.as_bytes()).unwrap();
            (row.message_id.clone(), payload.text.unwrap_or_default())
        })
        .collect();
    assert_eq!(
        texts.get(mid1).map(String::as_str),
        Some("first archived message")
    );
    assert_eq!(
        texts.get(mid2).map(String::as_str),
        Some("second archived message")
    );

    // 4. Retrying single-conversation and account-wide restore must be idempotent (0 newly
    //    restored, no duplicate rows).
    assert_eq!(
        dev2.restore_conversation_from_owner_mailbox(cid1.into())
            .await
            .unwrap(),
        0,
        "retrying single-conversation restore must report 0 newly inserted rows"
    );
    let msgs_after_retry: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(dev2.list_messages(cid1.into(), None, 50).unwrap()).unwrap();
    assert_eq!(
        msgs_after_retry.len(),
        2,
        "retrying restore must not create duplicate rows"
    );

    // 5. Preserving existing messages: insert a local-only message alongside `mid1`, remove `mid2`
    //    locally, then run `restoreConversationFromOwnerMailbox(cid1)`. It must restore only `mid2`
    //    (count == 1) while preserving both `mid1` and the local-only message.
    let local_only_mid = "00000000-0000-4000-8000-0000000d0599";
    let local_only_json =
        serde_json::to_string(&MLSMessagePayload::text("local-only message")).unwrap();
    drop(dev2);
    {
        let db = WasmAccountDb::new(Rc::new(
            SqliteConn::open(&db_path_for(&alice, dev2_id), &"ab".repeat(32)).unwrap(),
        ));
        db.write_tx(|tx| {
            let mut template = tx.get_message(mid1)?.expect("mid1 exists locally");
            tx.exec_with_text_params("DELETE FROM messages WHERE message_id = ?1", &[(1, mid2)])
                .map_err(|e| catbird_mls::MLSError::Internal(e.to_string()))?;
            template.message_id = local_only_mid.into();
            template.seq = 99;
            template.plaintext_json = local_only_json.clone();
            tx.insert_message(&template)?;
            Ok(())
        })
        .unwrap();
    }
    let dev2 = open_client(&alice, dev2_id).await;
    let msgs_before_step5: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(dev2.list_messages(cid1.into(), None, 50).unwrap()).unwrap();
    let before_ids: Vec<String> = msgs_before_step5
        .iter()
        .map(|row| row.message_id.clone())
        .collect();
    assert_eq!(
        msgs_before_step5.len(),
        2,
        "expected mid1 + local_only_mid before additive restore, got {before_ids:?}"
    );
    assert!(
        !before_ids.iter().any(|id| id == mid2),
        "mid2 must be absent locally before additive restore: {before_ids:?}"
    );
    let restored_step5 = dev2
        .restore_conversation_from_owner_mailbox(cid1.into())
        .await
        .unwrap();
    let msgs_preserved: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(dev2.list_messages(cid1.into(), None, 50).unwrap()).unwrap();
    let preserved_ids: BTreeSet<String> = msgs_preserved
        .iter()
        .map(|row| row.message_id.clone())
        .collect();
    assert_eq!(
        restored_step5, 1,
        "additive restore must insert only the missing archived message; before={before_ids:?}, after={preserved_ids:?}"
    );
    assert_eq!(msgs_preserved.len(), 3);
    assert!(preserved_ids.contains(mid1));
    assert!(preserved_ids.contains(mid2));
    assert!(
        preserved_ids.contains(local_only_mid),
        "existing local-only message must be preserved during archive restore"
    );
    assert_eq!(
        dev2.restore_conversation_from_owner_mailbox(cid1.into())
            .await
            .unwrap(),
        0,
        "subsequent retry must remain idempotent with preserved local-only message"
    );
    let msgs_preserved_retry: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(dev2.list_messages(cid1.into(), None, 50).unwrap()).unwrap();
    assert_eq!(msgs_preserved_retry.len(), 3);

    // 6. Explicit `restoreArchivedConversations` discovers and restores a second previously absent
    //    conversation (`cid2`) created on `dev1`, and retrying it again produces zero duplicates.
    let cid2 = "00000000-0000-4000-8000-0000000c0502";
    let mid3 = "00000000-0000-4000-8000-0000000d0503";
    let _ = dev1
        .create_group(
            cid2.into(),
            SEQUENCER.into(),
            peers_js,
            Some("Archive Restore Group 2".into()),
            None,
        )
        .await
        .unwrap();
    let _ = dev1
        .send_message(cid2.into(), mid3.into(), "second convo archived msg".into())
        .await
        .unwrap();
    let _ = dev1.flush_labyrinth_queue().await.unwrap();
    let _ = dev1.advance_read_state(cid2.into(), 1).await.unwrap();

    let convos_before_cid2: Vec<ConversationRow> =
        serde_wasm_bindgen::from_value(dev2.list_conversations(None, 50).unwrap()).unwrap();
    assert!(
        !convos_before_cid2.iter().any(|c| c.conversation_id == cid2),
        "{cid2} must be absent locally before explicit restoreArchivedConversations"
    );

    let summary_cid2: LabyrinthArchiveRestoreSummary =
        serde_wasm_bindgen::from_value(dev2.restore_archived_conversations().await.unwrap())
            .unwrap();
    assert!(
        summary_cid2.errors.is_empty(),
        "unexpected restore errors: {:?}",
        summary_cid2.errors
    );
    assert!(summary_cid2.conversations_discovered >= 2);
    assert_eq!(summary_cid2.conversations_restored, 1);
    assert_eq!(summary_cid2.messages_restored, 1);

    let convos_after_cid2: Vec<ConversationRow> =
        serde_wasm_bindgen::from_value(dev2.list_conversations(None, 50).unwrap()).unwrap();
    assert!(convos_after_cid2.iter().any(|c| c.conversation_id == cid1));
    assert!(convos_after_cid2.iter().any(|c| c.conversation_id == cid2));
    let cid2_msgs: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(dev2.list_messages(cid2.into(), None, 50).unwrap()).unwrap();
    assert_eq!(cid2_msgs.len(), 1);
    assert_eq!(cid2_msgs[0].message_id, mid3);

    let summary_retry: LabyrinthArchiveRestoreSummary =
        serde_wasm_bindgen::from_value(dev2.restore_archived_conversations().await.unwrap())
            .unwrap();
    assert!(
        summary_retry.errors.is_empty(),
        "unexpected retry errors: {:?}",
        summary_retry.errors
    );
    assert!(summary_retry.conversations_discovered >= 2);
    assert_eq!(summary_retry.conversations_restored, 0);
    assert_eq!(summary_retry.messages_restored, 0);
    let cid1_final: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(dev2.list_messages(cid1.into(), None, 50).unwrap()).unwrap();
    let cid2_final: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(dev2.list_messages(cid2.into(), None, 50).unwrap()).unwrap();
    assert_eq!(cid1_final.len(), 3);
    assert_eq!(cid2_final.len(), 1);

    drop(dev1);
    drop(dev2);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&alice, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&alice, dev2_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&bob, bob_dev));
}

/// Pending-approval devices must be rejected before any network or archive mutation on both
/// `revokeDevice` and `revokeLabyrinthDevice`.
#[wasm_bindgen_test]
async fn pending_device_cannot_revoke_device_or_labyrinth_device() {
    let _fx = install_fixture();
    let did = make_did("wave2pendingrev");
    let dev1_id = "00000000-0000-4000-8000-000000000501";
    let dev2_id = "00000000-0000-4000-8000-000000000502";

    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    dev1.enable_labyrinth_live().await.unwrap();

    let dev2 = open_client(&did, dev2_id).await;
    let _ = enroll(&dev2).await;
    assert!(dev2.is_device_pending_approval().unwrap());

    let calls_before = WORLD.with(|c| c.borrow().calls.clone());
    let revoke_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev2
            .revoke_device(dev1_id.into())
            .await
            .expect_err("pending device must not revokeDevice"),
    );
    assert!(
        revoke_err.contains("DevicePendingApproval"),
        "unexpected revokeDevice error: {revoke_err}"
    );
    WORLD.with(|c| assert_eq!(c.borrow().calls, calls_before));

    let lab_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev2
            .revoke_labyrinth_device("11".repeat(32))
            .await
            .expect_err("pending device must not revokeLabyrinthDevice"),
    );
    assert!(
        lab_err.contains("DevicePendingApproval"),
        "unexpected revokeLabyrinthDevice error: {lab_err}"
    );
    WORLD.with(|c| assert_eq!(c.borrow().calls, calls_before));

    drop(dev1);
    drop(dev2);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev2_id));
}

/// `revokeDevice` must verify target keys against CAR-proof-verified PDS `blue.catbird.chat.device`
/// records, failing closed when `getOwnDevices` tampers with or omits the key, when the PDS record
/// is missing, or when a retry entry in `web.unfinished_device_removals` mismatches PDS.
#[wasm_bindgen_test]
async fn revoke_device_verifies_target_key_against_pds_and_fails_closed() {
    let _fx = install_fixture();
    let did = make_did("wave2revpdsverify");
    let dev1_id = "00000000-0000-4000-8000-000000000511";
    let dev2_id = "00000000-0000-4000-8000-000000000512";

    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    dev1.enable_labyrinth_live().await.unwrap();
    add_archive_sibling(&dev1, &did, dev2_id).await;
    // Sync so `dev1` anchors `dev2`'s epoch before we simulate an interrupted retry where
    // `getOwnDevices` omits `dev2`.
    dev1.enable_labyrinth_live().await.unwrap();
    let epoch_before = archive_status(&dev1).epoch_seq;

    let (real_b64, real_hex) = WORLD.with(|c| {
        let w = c.borrow();
        let d = w.ds_devices[&did]
            .iter()
            .find(|d| d.device_id == dev2_id)
            .expect("dev2 in ds_devices");
        (
            d.signature_public_key_b64.clone(),
            hex::encode(&d.signature_public_key),
        )
    });

    // 1. Tampered `getOwnDevices` key fails closed before DS revocation or archive rotation.
    let revoke_calls_before = call_count("blue.catbird.chat.revokeDevice");
    WORLD.with(|c| {
        let mut w = c.borrow_mut();
        let d = w
            .ds_devices
            .get_mut(&did)
            .unwrap()
            .iter_mut()
            .find(|d| d.device_id == dev2_id)
            .unwrap();
        d.signature_public_key_b64 = STANDARD.encode([0xAAu8; 32]);
    });
    let tamper_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .revoke_device(dev2_id.into())
            .await
            .expect_err("tampered getOwnDevices key must fail closed"),
    );
    assert!(
        tamper_err.contains("mismatched with verified PDS record"),
        "unexpected tamper error: {tamper_err}"
    );
    assert_eq!(
        call_count("blue.catbird.chat.revokeDevice"),
        revoke_calls_before
    );
    assert_eq!(archive_status(&dev1).epoch_seq, epoch_before);
    assert!(!WORLD.with(|c| c
        .borrow()
        .chat_device_revocations
        .contains_key(&(did.clone(), dev2_id.to_owned()))));

    // 2. Omitted `getOwnDevices` key fails closed instead of skipping Labyrinth rotation.
    WORLD.with(|c| {
        let mut w = c.borrow_mut();
        let d = w
            .ds_devices
            .get_mut(&did)
            .unwrap()
            .iter_mut()
            .find(|d| d.device_id == dev2_id)
            .unwrap();
        d.signature_public_key_b64.clear();
    });
    let omitted_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .revoke_device(dev2_id.into())
            .await
            .expect_err("omitted getOwnDevices key must fail closed"),
    );
    assert!(
        omitted_err.contains("missing or mismatched with verified PDS record"),
        "unexpected omitted-key error: {omitted_err}"
    );
    assert_eq!(
        call_count("blue.catbird.chat.revokeDevice"),
        revoke_calls_before
    );
    assert_eq!(archive_status(&dev1).epoch_seq, epoch_before);

    // 3. Missing PDS `blue.catbird.chat.device` record fails closed.
    WORLD.with(|c| {
        let mut w = c.borrow_mut();
        let d = w
            .ds_devices
            .get_mut(&did)
            .unwrap()
            .iter_mut()
            .find(|d| d.device_id == dev2_id)
            .unwrap();
        d.signature_public_key_b64 = real_b64.clone();
    });
    let saved_pds_record = WORLD.with(|c| {
        c.borrow_mut()
            .chat_devices
            .remove(&(did.clone(), dev2_id.to_owned()))
            .expect("dev2 PDS device record")
    });
    let missing_pds_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .revoke_device(dev2_id.into())
            .await
            .expect_err("missing PDS device record must fail closed"),
    );
    assert!(
        missing_pds_err.contains("missing verified PDS blue.catbird.chat.device record"),
        "unexpected missing-PDS error: {missing_pds_err}"
    );
    assert_eq!(
        call_count("blue.catbird.chat.revokeDevice"),
        revoke_calls_before
    );
    WORLD.with(|c| {
        c.borrow_mut()
            .chat_devices
            .insert((did.clone(), dev2_id.to_owned()), saved_pds_record);
    });

    // 4. Retry path when `getOwnDevices` omits the target: `web.unfinished_device_removals` is
    //    cross-checked against PDS (tampered fails closed, matching succeeds).
    WORLD.with(|c| {
        c.borrow_mut()
            .omit_from_get_own_devices
            .insert(dev2_id.to_owned());
    });
    drop(dev1);
    account_db(&did, dev1_id)
        .write_tx(|tx| {
            tx.put_account_meta(
                "web.unfinished_device_removals",
                &json!({ dev2_id: "bb".repeat(32) }).to_string(),
                1,
            )
        })
        .unwrap();
    let dev1 = open_client(&did, dev1_id).await;
    let retry_mismatch_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &dev1
            .revoke_device(dev2_id.into())
            .await
            .expect_err("tampered unfinished_device_removals key must fail closed"),
    );
    assert!(
        retry_mismatch_err.contains("mismatched with verified PDS record"),
        "unexpected retry mismatch error: {retry_mismatch_err}"
    );
    assert_eq!(archive_status(&dev1).epoch_seq, epoch_before);
    drop(dev1);

    account_db(&did, dev1_id)
        .write_tx(|tx| {
            tx.put_account_meta(
                "web.unfinished_device_removals",
                &json!({ dev2_id: real_hex }).to_string(),
                2,
            )
        })
        .unwrap();
    let dev1 = open_client(&did, dev1_id).await;
    let retry_report: DeviceRevocationReport =
        serde_wasm_bindgen::from_value(dev1.revoke_device(dev2_id.into()).await.unwrap()).unwrap();
    assert!(retry_report.ds_revoked);
    assert!(retry_report.pds_record_deleted);
    assert!(retry_report.labyrinth_rotated);
    assert!(archive_status(&dev1).epoch_seq > epoch_before);

    drop(dev1);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev2_id));
}

/// A pre-existing duplicate `blue.catbird.chat.deviceRevocation` record on the PDS signed by an
/// unverified DS-only key must be rejected (`pds_record_deleted == false`), whereas a duplicate
/// record signed by a PDS-verified sibling key is accepted on retry.
#[wasm_bindgen_test]
async fn revoke_device_rejects_forged_duplicate_pds_revocation_signed_by_unverified_ds_key() {
    let _fx = install_fixture();
    let did = make_did("wave2forgedrev");
    let dev1_id = "00000000-0000-4000-8000-000000000521";
    let dev2_id = "00000000-0000-4000-8000-000000000522";
    let rogue_dev_id = "00000000-0000-4000-8000-000000000529";

    let dev1 = open_client(&did, dev1_id).await;
    let _ = enroll(&dev1).await;
    dev1.enable_labyrinth_live().await.unwrap();
    let _bootstrap = dev1.create_recovery_code_live().await.unwrap();
    let dev2 = open_client(&did, dev2_id).await;
    let _ = enroll(&dev2).await;
    dev1.approve_device(dev2_id.into()).await.unwrap();
    let _ = enroll(&dev2).await;
    drop(dev2);

    // Inject an unverified DS-only device (present in `getOwnDevices`, absent from PDS
    // `blue.catbird.chat.device`) and plant a duplicate `deviceRevocation` signed by that key.
    let rogue_signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    let rogue_pk = rogue_signer.public().to_vec();
    let forged_create = chat_wire::build_pds_device_revocation_create_record_body_at(
        &did,
        rogue_dev_id,
        dev2_id,
        "2026-11-16T00:00:00.000Z",
        &rogue_signer,
        Some("revoked_by_sibling"),
    )
    .unwrap();
    let forged_create_json: Value = serde_json::from_slice(&forged_create).unwrap();
    let forged_record = canonical_record(&forged_create_json["record"]).unwrap();
    WORLD.with(|c| {
        let mut w = c.borrow_mut();
        w.ds_devices
            .entry(did.clone())
            .or_default()
            .push(EnrolledDevice {
                device_id: rogue_dev_id.to_owned(),
                key_id: hex::encode(&Sha256::digest(&rogue_pk)[..16]),
                signature_public_key_b64: STANDARD.encode(&rogue_pk),
                signature_public_key: rogue_pk,
                auth_generation: 1,
                status: "active".to_owned(),
                dr_revision: 0,
                key_packages: Vec::new(),
                joined_seq: 1,
                removed_seq: None,
                revoked_at: None,
            });
        w.forged_duplicate_device_revocation
            .insert((did.clone(), dev2_id.to_owned()), forged_record);
    });

    // DS revocation completes, but the forged duplicate PDS record must NOT be accepted as
    // verified (`pds_record_deleted == false`).
    let forged_report: DeviceRevocationReport =
        serde_wasm_bindgen::from_value(dev1.revoke_device(dev2_id.into()).await.unwrap()).unwrap();
    assert!(forged_report.ds_revoked);
    assert!(
        !forged_report.pds_record_deleted,
        "duplicate PDS deviceRevocation signed by unverified DS key must not be accepted"
    );

    // Removing the forged record and retrying publishes a valid PDS revocation signed by `dev1`,
    // and a subsequent retry accepts the duplicate signed by the PDS-verified `dev1` key even
    // though `dev2` is now already revoked on both DS and PDS.
    WORLD.with(|c| {
        c.borrow_mut()
            .forged_duplicate_device_revocation
            .remove(&(did.clone(), dev2_id.to_owned()));
    });
    let published: DeviceRevocationReport =
        serde_wasm_bindgen::from_value(dev1.revoke_device(dev2_id.into()).await.unwrap()).unwrap();
    assert!(published.pds_record_deleted);

    let retry: DeviceRevocationReport =
        serde_wasm_bindgen::from_value(dev1.revoke_device(dev2_id.into()).await.unwrap()).unwrap();
    assert!(retry.pds_record_deleted);

    drop(dev1);
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev1_id));
    let _ = SqliteConn::delete_opfs_database(&db_path_for(&did, dev2_id));
}

// The transcript is in catbird-sim, which is not published, so a clean checkout cannot build this.
// With that repository beside this one, run it with `--features catbird-sim-fixtures`.
#[cfg(feature = "catbird-sim-fixtures")]
#[wasm_bindgen_test]
fn wave2_golden_50_wasm_conformance_verifies_transcript_and_tamper_fails_closed() {
    use catbird_mls_web::verify_golden_transcript_json;
    let raw = include_str!(
        "../../catbird-sim/fixtures/golden_50/transcript_01_direct_1to1_bootstrap_accept_reply.json"
    );
    let report_js = verify_golden_transcript_json(raw).expect("verify golden transcript #01");
    let report: Value = serde_wasm_bindgen::from_value(report_js).unwrap();
    assert_eq!(report["index"], 1);
    assert_eq!(report["category"], "direct1_to1");
    assert!(report["wireFrameCount"].as_u64().unwrap() > 0);
    assert!(report["conversationCount"].as_u64().unwrap() >= 1);
    assert!(report["openDeviceCount"].as_u64().unwrap() >= 1);

    // Tampered wire_digest_blake3 must fail closed.
    let mut tampered: Value = serde_json::from_str(raw).unwrap();
    tampered["wire_digest_blake3"] = json!("0".repeat(64));
    let err = verify_golden_transcript_json(&serde_json::to_string(&tampered).unwrap())
        .expect_err("tampered wire_digest_blake3 must fail");
    assert!(catbird_mls_web::wasm_error::js_error_diagnostic(&err)
        .contains("wire_digest_blake3 mismatch"));
}

#[cfg(feature = "golden-conformance")]
#[wasm_bindgen_test]
fn wave2_serde_json_raw_value_regressions() {
    use catbird_mls_web::verify_golden_transcript_json;

    // 1. Deeply nested `$serde_json::private::RawValue` payload must be rejected gracefully
    //    without overflowing the WASM stack (RUSTSEC-2026-0650 / RUSTSEC-2026-0649).
    let depth = 512;
    let mut nested_raw_value = String::with_capacity(depth * 40);
    for _ in 0..depth {
        nested_raw_value.push_str(r#"{"$serde_json::private::RawValue":"#);
    }
    nested_raw_value.push_str("null");
    for _ in 0..depth {
        nested_raw_value.push('}');
    }
    assert!(
        verify_golden_transcript_json(&nested_raw_value).is_err(),
        "nested $serde_json::private::RawValue payload must fail closed"
    );

    // 2. `verify_golden_transcript_json` must preserve exact non-alphabetical key order in
    //    `wire_frames` when computing `wire_digest_blake3` without `serde_json/raw_value`.
    let wire_frames_raw = concat!(
        r#"[{"url":"https://ds.example/xrpc/test","status":200,"seq":1,"#,
        r#""response_body_blake3":"0000000000000000000000000000000000000000000000000000000000000000","#,
        r#""request_body_blake3":"1111111111111111111111111111111111111111111111111111111111111111","#,
        r#""method":"POST","device_id":"dev-1"}]"#,
    );
    let wire_digest = blake3::hash(wire_frames_raw.as_bytes())
        .to_hex()
        .to_string();
    let post_state_bytes = serde_json::to_vec(&json!({
        "conversations": [],
        "devices": [],
        "assertions": {},
    }))
    .unwrap();
    let post_state_digest = blake3::hash(&post_state_bytes).to_hex().to_string();
    let synthetic = format!(
        concat!(
            r#"{{"schema_version":"catbird.golden-transcript.v1","index":1,"slug":"raw-order","#,
            r#""category":"direct1_to1","seed":7,"wire_frames":{},"wire_digest_blake3":"{}","#,
            r#""conversations":[],"devices":[],"assertions":{{}},"post_state_blake3":"{}"}}"#,
        ),
        wire_frames_raw, wire_digest, post_state_digest
    );
    let report_js =
        verify_golden_transcript_json(&synthetic).expect("verify synthetic golden transcript");
    let report: Value = serde_wasm_bindgen::from_value(report_js).unwrap();
    assert_eq!(report["index"], 1);
    assert_eq!(report["wireFrameCount"], 1);
    assert_eq!(report["wireDigestBlake3"], wire_digest);

    // 3. Duplicate fields inside a `wire_frames` entry (e.g. two `seq` entries) must still be
    //    rejected by the typed `GoldenWireFrameView` decoder rather than silently deduplicated
    //    through `serde_json::Value`.
    let dup_wire_frames_raw = concat!(
        r#"[{"seq":1,"seq":2,"url":"https://ds.example/xrpc/test","status":200,"#,
        r#""response_body_blake3":"0000000000000000000000000000000000000000000000000000000000000000","#,
        r#""request_body_blake3":"1111111111111111111111111111111111111111111111111111111111111111","#,
        r#""method":"POST","device_id":"dev-1"}]"#,
    );
    let dup_wire_digest = blake3::hash(dup_wire_frames_raw.as_bytes())
        .to_hex()
        .to_string();
    let dup_synthetic = format!(
        concat!(
            r#"{{"schema_version":"catbird.golden-transcript.v1","index":1,"slug":"dup-frame-field","#,
            r#""category":"direct1_to1","seed":7,"wire_frames":{},"wire_digest_blake3":"{}","#,
            r#""conversations":[],"devices":[],"assertions":{{}},"post_state_blake3":"{}"}}"#,
        ),
        dup_wire_frames_raw, dup_wire_digest, post_state_digest
    );
    let dup_err = verify_golden_transcript_json(&dup_synthetic)
        .expect_err("duplicate frame field in wire_frames must fail closed");
    let dup_err_msg = catbird_mls_web::wasm_error::js_error_diagnostic(&dup_err);
    assert!(
        dup_err_msg.contains("parse typed wire_frames") && dup_err_msg.contains("duplicate field"),
        "expected duplicate field error from typed wire_frames decode, got: {dup_err_msg}"
    );
}

#[wasm_bindgen_test]
async fn search_messages_scans_opfs_across_rooms_pages_and_caps_at_100() {
    use catbird_mls::storage::{ConversationRow, GroupMetadataRow};

    let alice = make_did("searchopfs");
    let dev = "dev-search-opfs";
    let key_hex = "ab".repeat(32);
    let db_path = db_path_for(&alice, dev);

    // Open once so the OPFS SQLite schema is initialized, then seed conversations and
    // messages directly in OPFS without opening any room via listMessages.
    let client = open_client(&alice, dev).await;
    drop(client);

    let room_meta = "00000000-0000-4000-8000-00000000a001";
    let room_history = "00000000-0000-4000-8000-00000000a002";
    let room_cap = "00000000-0000-4000-8000-00000000a003";
    let room_late = "00000000-0000-4000-8000-00000000a004";
    let peer_did = make_did("peersearch");
    let peer = peer_did.as_str();

    {
        let db = WasmAccountDb::new(Rc::new(SqliteConn::open(&db_path, &key_hex).unwrap()));
        db.write_tx(|tx| {
            // Room 1: metadata title overrides row title; includes displayable media/system rows,
            // malformed JSON, and non-displayable reaction/admin/control rows.
            tx.upsert_conversation(&ConversationRow {
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                generation: 1,
                epoch: 1,
                last_seq: 11,
                sequencer_did: SEQUENCER.into(),
                space_uri: None,
                title: Some("Old Row Title".into()),
                unread_count: 0,
                updated_at_ms: 5_000,
            })?;
            tx.upsert_group_metadata(&GroupMetadataRow {
                conversation_id: room_meta.into(),
                metadata_version: 1,
                epoch: 1,
                title: Some("Secret Lab".into()),
                description: None,
                avatar_setter_did: None,
                avatar_blob_cid: None,
                avatar_sym_key: None,
                avatar_sha256: None,
                avatar_mime_type: None,
                metadata_json: "{}".into(),
                updated_at_ms: 5_000,
            })?;
            tx.insert_message(&MessageRow {
                message_id: "msg-meta-1".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 1,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: serde_json::to_string(&MLSMessagePayload::text(
                    "Launch the QUASAR Beacon at dawn",
                ))
                .unwrap(),
                created_at_ms: 10_000,
                is_own: false,
            })?;
            tx.insert_message(&MessageRow {
                message_id: "msg-malformed".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 2,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: "{not valid json quasar fallback".into(),
                created_at_ms: 12_000,
                is_own: false,
            })?;
            // Non-displayable control payloads that must be filtered out before matching.
            tx.insert_message(&MessageRow {
                message_id: "msg-control-removed-reaction".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 3,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: r#"{"version":1,"messageType":"reaction","reaction":{"action":"remove","emoji":"🔥","messageId":"msg-meta-1"}}"#.into(),
                created_at_ms: 13_000,
                is_own: false,
            })?;
            tx.insert_message(&MessageRow {
                message_id: "msg-control-added-reaction".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 4,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: r#"{"version":1,"messageType":"reaction","reaction":{"action":"add","emoji":"👍","messageId":"msg-meta-1"}}"#.into(),
                created_at_ms: 13_500,
                is_own: false,
            })?;
            tx.insert_message(&MessageRow {
                message_id: "msg-control-admin-roster".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 5,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: r#"{"version":1,"messageType":"adminRoster","roster":["did:plc:peersearchaaaaaaaaaaaaaa"]}"#.into(),
                created_at_ms: 14_000,
                is_own: false,
            })?;
            tx.insert_message(&MessageRow {
                message_id: "msg-control-admin-action".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 6,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: r#"{"version":1,"messageType":"adminAction","action":"promote","target":"did:plc:peersearchaaaaaaaaaaaaaa"}"#.into(),
                created_at_ms: 14_500,
                is_own: false,
            })?;
            tx.insert_message(&MessageRow {
                message_id: "msg-control-read-receipt".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 7,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: r#"{"version":1,"messageType":"readReceipt","readReceipt":{"messageId":"msg-meta-1"}}"#.into(),
                created_at_ms: 15_000,
                is_own: false,
            })?;
            tx.insert_message(&MessageRow {
                message_id: "msg-control-typing".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 8,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: r#"{"version":1,"messageType":"typing"}"#.into(),
                created_at_ms: 15_500,
                is_own: false,
            })?;
            // Displayable media and system rows that must remain searchable.
            tx.insert_message(&MessageRow {
                message_id: "msg-media-voice".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 9,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: r#"{"version":1,"messageType":"text","embed":{"type":"audio","data":{"blob_id":"a1"}}}"#.into(),
                created_at_ms: 16_000,
                is_own: false,
            })?;
            tx.insert_message(&MessageRow {
                message_id: "msg-media-image".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 10,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: r#"{"version":1,"messageType":"text","text":"Nebula snapshot","embed":{"type":"image","data":{"blob_id":"i1"}}}"#.into(),
                created_at_ms: 16_500,
                is_own: false,
            })?;
            tx.insert_message(&MessageRow {
                message_id: "msg-system-backup".into(),
                conversation_id: room_meta.into(),
                group_id: vec![1, 1, 1],
                epoch: 1,
                seq: 11,
                sender_did: peer.into(),
                sender_device_id: "peer-dev".into(),
                plaintext_json: r#"{"version":1,"messageType":"system","backupPolicy":1,"noBackup":true,"historyBackupChange":true}"#.into(),
                created_at_ms: 17_000,
                is_own: false,
            })?;

            // Room 2: no title or metadata (falls back to member DIDs); 80 messages with match
            // buried at seq 5 (beyond the 50-message initial UI page).
            tx.upsert_conversation(&ConversationRow {
                conversation_id: room_history.into(),
                group_id: vec![2, 2, 2],
                generation: 1,
                epoch: 1,
                last_seq: 80,
                sequencer_did: SEQUENCER.into(),
                space_uri: None,
                title: None,
                unread_count: 0,
                updated_at_ms: 6_000,
            })?;
            for seq in 1..=80_i64 {
                let body = if seq == 5 {
                    "Deep archive Quasar hit beyond page one".to_string()
                } else {
                    format!("Routine chatter #{seq}")
                };
                tx.insert_message(&MessageRow {
                    message_id: format!("msg-hist-{seq:03}"),
                    conversation_id: room_history.into(),
                    group_id: vec![2, 2, 2],
                    epoch: 1,
                    seq,
                    sender_did: peer.into(),
                    sender_device_id: "peer-dev".into(),
                    plaintext_json: serde_json::to_string(&MLSMessagePayload::text(&body)).unwrap(),
                    created_at_ms: 20_000 + seq,
                    is_own: false,
                })?;
            }

            // Room 3 (highest updated_at_ms, scanned first): 115 matching messages that fill
            // the 100-hit bounded heap before later rooms are scanned.
            tx.upsert_conversation(&ConversationRow {
                conversation_id: room_cap.into(),
                group_id: vec![3, 3, 3],
                generation: 1,
                epoch: 1,
                last_seq: 115,
                sequencer_did: SEQUENCER.into(),
                space_uri: None,
                title: Some("Cap Room".into()),
                unread_count: 0,
                updated_at_ms: 9_000,
            })?;
            for seq in 1..=115_i64 {
                tx.insert_message(&MessageRow {
                    message_id: format!("msg-cap-{seq:03}"),
                    conversation_id: room_cap.into(),
                    group_id: vec![3, 3, 3],
                    epoch: 1,
                    seq,
                    sender_did: alice.clone(),
                    sender_device_id: dev.into(),
                    plaintext_json: serde_json::to_string(&MLSMessagePayload::text(&format!(
                        "OverflowNeedle item {seq}"
                    )))
                    .unwrap(),
                    created_at_ms: 100_000 + seq * 10,
                    is_own: true,
                })?;
            }

            // Room 4 (lowest updated_at_ms, scanned last): contains strictly newer matches and
            // tied timestamps (same created_at_ms with higher seq, and same created_at_ms + seq
            // with higher/lower message_id) to verify bounded top-100 ordering across rooms.
            tx.upsert_conversation(&ConversationRow {
                conversation_id: room_late.into(),
                group_id: vec![4, 4, 4],
                generation: 1,
                epoch: 1,
                last_seq: 120,
                sequencer_did: SEQUENCER.into(),
                space_uri: None,
                title: Some("Late Room".into()),
                unread_count: 0,
                updated_at_ms: 4_000,
            })?;
            for (message_id, seq, created_at_ms) in [
                ("msg-late-tie-higher-seq", 120_i64, 101_150_i64),
                ("msg-z-tie", 115_i64, 101_150_i64),
                ("msg-a-tie", 115_i64, 101_150_i64),
                ("msg-late-newest-a", 1_i64, 200_000_i64),
                ("msg-late-newest-z", 1_i64, 200_000_i64),
                ("msg-late-newest-seq2", 2_i64, 200_000_i64),
            ] {
                tx.insert_message(&MessageRow {
                    message_id: message_id.into(),
                    conversation_id: room_late.into(),
                    group_id: vec![4, 4, 4],
                    epoch: 1,
                    seq,
                    sender_did: alice.clone(),
                    sender_device_id: dev.into(),
                    plaintext_json: serde_json::to_string(&MLSMessagePayload::text(&format!(
                        "OverflowNeedle late {message_id}"
                    )))
                    .unwrap(),
                    created_at_ms,
                    is_own: true,
                })?;
            }
            Ok(())
        })
        .expect("seed OPFS search fixtures");
    }

    let client = open_client(&alice, dev).await;

    // 1. Blank and whitespace queries return empty.
    let empty_hits: Vec<Value> =
        serde_wasm_bindgen::from_value(client.search_messages("   ".into()).unwrap()).unwrap();
    assert!(empty_hits.is_empty(), "blank query should return no hits");

    // 2. Case-insensitive search finds hits in unopened rooms, beyond the first 50 messages,
    //    and malformed JSON rows without throwing, sorted newest first.
    let quasar_hits: Vec<Value> =
        serde_wasm_bindgen::from_value(client.search_messages("qUaSaR".into()).unwrap()).unwrap();
    assert_eq!(quasar_hits.len(), 3);
    assert_eq!(quasar_hits[0]["messageId"], "msg-hist-005");
    assert_eq!(quasar_hits[0]["conversationId"], room_history);
    let hist_name = quasar_hits[0]["conversationName"].as_str().unwrap_or("");
    assert!(
        hist_name.contains(peer),
        "untitled room should fall back to member DIDs, got: {hist_name}"
    );
    assert_eq!(quasar_hits[1]["messageId"], "msg-malformed");
    assert_eq!(quasar_hits[1]["conversationName"], "Secret Lab");
    assert_eq!(quasar_hits[2]["messageId"], "msg-meta-1");
    assert_eq!(quasar_hits[2]["conversationName"], "Secret Lab");
    assert_eq!(
        quasar_hits[2]["content"],
        "Launch the QUASAR Beacon at dawn"
    );

    // 3. Non-displayable rows (reaction additions/removals, admin records, hidden controls)
    //    never produce search hits.
    for query in [
        "reaction",
        "reacted",
        "👍",
        "group settings",
        "admin",
        "readreceipt",
        "typing",
    ] {
        let control_hits: Vec<Value> =
            serde_wasm_bindgen::from_value(client.search_messages(query.into()).unwrap()).unwrap();
        assert!(
            control_hits.is_empty(),
            "non-displayable control row should not match query `{query}`, got: {control_hits:?}"
        );
    }

    // 4. Displayable media and system rows remain searchable.
    let voice_hits: Vec<Value> =
        serde_wasm_bindgen::from_value(client.search_messages("voice message".into()).unwrap())
            .unwrap();
    assert_eq!(voice_hits.len(), 1);
    assert_eq!(voice_hits[0]["messageId"], "msg-media-voice");

    let image_hits: Vec<Value> =
        serde_wasm_bindgen::from_value(client.search_messages("nebula snapshot".into()).unwrap())
            .unwrap();
    assert_eq!(image_hits.len(), 1);
    assert_eq!(image_hits[0]["messageId"], "msg-media-image");

    let system_hits: Vec<Value> = serde_wasm_bindgen::from_value(
        client
            .search_messages("history backup turned on".into())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(system_hits.len(), 1);
    assert_eq!(system_hits[0]["messageId"], "msg-system-backup");

    // 5. Bounds retained results to 100 newest while scanning, including newer matches and
    //    tied timestamps discovered in later rooms.
    let cap_hits: Vec<Value> =
        serde_wasm_bindgen::from_value(client.search_messages("overflowneedle".into()).unwrap())
            .unwrap();
    assert_eq!(cap_hits.len(), 100);
    let top_ids: Vec<&str> = cap_hits
        .iter()
        .take(7)
        .map(|hit| hit["messageId"].as_str().unwrap())
        .collect();
    assert_eq!(
        top_ids,
        vec![
            "msg-late-newest-seq2",
            "msg-late-newest-z",
            "msg-late-newest-a",
            "msg-late-tie-higher-seq",
            "msg-z-tie",
            "msg-cap-115",
            "msg-a-tie",
        ]
    );
    assert_eq!(cap_hits[99]["messageId"], "msg-cap-022");
    assert!(
        cap_hits[0]["createdAtMs"].as_f64().unwrap()
            > cap_hits[99]["createdAtMs"].as_f64().unwrap()
    );
}

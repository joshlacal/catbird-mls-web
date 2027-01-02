//! Seed 2323 and sync-verification regressions for `WasmMlsClient` over real encrypted OPFS. A
//! stateful fetch fixture applies the `mls-ds` send-order rule (an unresolved send is accepted
//! only if `(prior.generation, prior.epoch, sendCounter)` exceeds the device's last accepted send
//! in the conversation, otherwise `StaleSend`) and returns real `I13` ES256 receipts under a
//! rotatable `#mls-receipt-<n>` method. Alice and Bob are enrolled clients sharing one MLS group,
//! built in their account databases the way `createGroup` plus Bob's Welcome import leave it.
#![cfg(target_arch = "wasm32")]
mod common;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use catbird_mls::canonical_transport::{derive_key_id, CanonicalOperation};
use catbird_mls::client::deletion_authority::{
    self as deletion_authority, UnverifiedAccountDeletion, UnverifiedDeletionReason,
};
use catbird_mls::client::send_counter::send_counter_gap_key;
use catbird_mls::client::{chat_wire, QueuedLabyrinthArchivePayload};
use catbird_mls::metadata::derive_metadata_key_from_group;
use catbird_mls::storage::driver_wasm::WasmSqlBackend as _;
use catbird_mls::storage::{ConversationRow, MessageRow};
use catbird_mls::MLSMessagePayload;
use catbird_mls_web::WasmMlsClient;
use common::client::{
    account_db, capabilities, credential, device_signer, did, enroll, enroll_at_home,
    open_client as open, open_client_at_home as open_at_home,
};
use common::fetch::RestoreFetch;
use common::pds::{pds_repo_op, pds_repo_op_closure};
use common::receipt::{
    jwk_did_doc_for, receipt_for, receipt_for_closure, receipt_kid_for, sequencer_key,
};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;
wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[wasm_bindgen(inline_js = r#"
let receiptFor;
let pdsRepo;
let ds;
const bytes = (v) => (typeof v === 'string' ? v : v.$bytes);
const compare = (a, b) => {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  return 0;
};
function attempt(text, outcome) {
  const b = JSON.parse(text).signedRequest.body;
  ds.sends.push({messageId: b.messageId, sendCounter: b.sendCounter,
    ciphertext: bytes(b.applicationMessage.bytes), outcome});
}
// mls-ds `resolve_application_send`: the idempotency lookup, then the per-device order rule.
function sequence(text) {
  const signedRequest = JSON.parse(text).signedRequest;
  const b = signedRequest.body;
  const cid = b.prior.conversationId;
  const done = ds.accepted[`${cid} ${b.messageId}`];
  if (done) {
    attempt(text, done.text === text ? 'replayed' : 'conflict');
    return done.text === text ? [200, done.response] : [409, {error: 'InvalidRequest', message: 'messageId conflict'}];
  }
  const device = `${cid} ${b.actorDid} ${b.actorDeviceId}`;
  const position = [b.prior.generation, b.prior.epoch, b.sendCounter];
  const last = ds.order[device];
  if (ds.refuse || (ds.enforce && last && compare(position, last) <= 0)) {
    attempt(text, 'stale');
    return [400, {error: 'StaleSend', message: 'StaleSend'}];
  }
  if (!last || compare(position, last) > 0) ds.order[device] = position;
  attempt(text, 'accepted');
  const seq = ++ds.seq[cid];
  const entry = {$type: 'blue.catbird.chat.defs#applicationEntry', entryId: b.messageId,
    conversationId: cid, seq, signedRequest,
    sequencerReceipt: JSON.parse(receiptFor(JSON.stringify({body: b, seq, keyGeneration: ds.keyGeneration}))),
    receivedAt: new Date().toISOString()};
  ds.entries[cid].push(entry);
  ds.accepted[`${cid} ${b.messageId}`] = {text, response: {entry}};
  return [200, {entry}];
}
// A signed transition or acceptance is sequenced as the entry its body names, and its `next` is
// the conversation's state coordinate.
function transition(text, sequencerDid) {
  ds.transitions.push(text);
  const submitted = JSON.parse(text).signedRequest;
  const signedRequest = {...submitted, signature: {$bytes: bytes(submitted.signature)}};
  const b = signedRequest.body;
  const cid = (b.next || b.prior).conversationId;
  const seq = ++ds.seq[cid];
  const receiptInput = {
    body: b, seq, entryId: b.transitionId, control: true, keyGeneration: ds.keyGeneration};
  if (sequencerDid) receiptInput.sequencerDid = sequencerDid;
  const entry = {$type: `blue.catbird.chat.defs#${b.$type.split('#')[1].replace(/(Transition)?Body$/, 'Entry')}`,
    entryId: b.transitionId, conversationId: cid, seq, signedRequest, receivedAt: b.signedAt,
    sequencerReceipt: JSON.parse(receiptFor(JSON.stringify(receiptInput)))};
  ds.entries[cid].push(entry);
  if (b.next) ds.coords[cid] = b.next;
  return entry;
}
// mls-ds opens an acceptance's add recovery bound to its `next`, reserving one of the KeyPackages
// the accepting device enrolled with, lists it in `getConversationState` and answers with it.
function openRecovery(b) {
  const kp = (ds.kps[b.actorDeviceId] || []).shift();
  if (!kp) return undefined;
  const cid = b.next.conversationId;
  const ids = {conversationId: cid, recoveryRequestId: b.recoveryRequestId, boundCoordinate: b.next,
    requesterDid: b.actorDid, requesterDeviceId: b.actorDeviceId};
  const view = {$type: 'blue.catbird.chat.defs#leafRecoveryView', ...ids,
    recoveryKind: 'add', status: 'open', requestedAt: b.signedAt, expiresAt: '2099-01-01T00:00:00.000Z',
    reservation: {...ids, requesterKeyId: b.keyId, requesterAuthGeneration: b.authGeneration,
      keyPackageRef: kp.keyPackageRef, cipherSuite: 'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519',
      purpose: 'leafRecovery', status: 'active', expiresAt: '2099-01-01T00:00:00.000Z', keyPackage: kp}};
  (ds.recoveries[cid] ||= []).push(view);
  return view;
}
const entryAt = (cid, seq) => ds.entries[cid].find((e) => e.seq === seq);
export function installDs(receipt, repoOp, didDoc, crossHomeDidDoc) {
  receiptFor = receipt;
  pdsRepo = repoOp;
  ds = {records: {}, sends: [], accepted: {}, order: {}, seq: {}, entries: {}, held: [],
    hold: 0, lose: 0, refuse: false, enforce: true, keyGeneration: 1, acks: 0, repoReadAuth: [],
    transitions: [], loseTransition: 0, inventory: {}, welcomes: {}, inbox: {}, welcomeAcks: [],
    floor: {}, kps: {}, coords: {}, recoveries: {}, acked: {}, participants: {},
    nextAcceptanceSequencer: null, nextAcceptanceEntry: null};
  const { jsonReply, handlePlcDidDoc, handlePdsRepoOp } = globalThis.__catbirdTestFetch;
  globalThis.fetch = async (request) => {
    const reply = (body, status = 200) => jsonReply(request.url, body, status);
    const url = new URL(request.url);
    if (url.hostname === 'plc.directory') {
      return handlePlcDidDoc(request, url, pdsRepo, 'https://pds.catbird.test');
    }
    if (url.pathname === '/.well-known/did.json')
      return reply(JSON.parse(url.hostname === 'home-b.example.org' ? crossHomeDidDoc : didDoc));
    const nsid = url.pathname.replace('/xrpc/', '');
    const text = request.method === 'POST' ? await request.clone().text() : '';
    if (nsid === 'com.atproto.repo.listRecords' || nsid === 'com.atproto.sync.getRecord') {
      ds.repoReadAuth.push(request.headers.get('authorization'));
    }
    const pdsResp = handlePdsRepoOp(nsid, request, url, text, ds.records, pdsRepo);
    if (pdsResp) return pdsResp;
    const b = text ? JSON.parse(text).signedRequest?.body : undefined;
    const device = url.searchParams.get('actorDeviceId');
    switch (nsid) {
      case 'com.atproto.server.getServiceAuth': return reply({token: 'service-auth'});
      case 'blue.catbird.chat.enrollDevice':
        ds.kps[b.deviceId] = b.keyPackages.slice();
        return reply({device: {deviceId: b.deviceId, keyId: b.keyId, signaturePublicKey: b.signaturePublicKey,
          authGeneration: 1, status: 'active', availablePackageCount: 2, reservedPackageCount: 0,
          createdAt: '2026-11-07T00:00:00.000Z', updatedAt: '2026-11-07T00:00:00.000Z'}});
      case 'blue.catbird.chat.publishDirectRequestKeys': return reply({revision: b.revision, enabled: true});
      case 'blue.catbird.chat.replenishKeyPackages': return reply({acceptedCount: b.keyPackages.length});
      case 'blue.catbird.chat.sendMessage': {
        if (ds.hold > 0) {
          ds.hold--;
          ds.held.push(text);
          attempt(text, 'held');
          throw new TypeError('network held sendMessage');
        }
        const [status, body] = sequence(text);
        if (status === 200 && ds.lose > 0) {
          ds.lose--;
          throw new TypeError('sendMessage response lost');
        }
        return reply(body, status);
      }
      // A device reads only the entries from its readable floor on (`readableFrom`).
      case 'blue.catbird.chat.getEntries': {
        const after = Number(url.searchParams.get('afterSeq'));
        const cid = url.searchParams.get('conversationId');
        const result = {entries: (ds.entries[cid] || [])
          .filter((e) => e.seq > after && e.seq >= (ds.floor[device] || 0)), hasMore: false};
        if (ds.overlap?.cid === cid) {
          const afterDeletion = Number(url.searchParams.get('deletionsAfter'));
          ds.overlap.reads.push([after, afterDeletion]);
          result.conversationState = {state: {}, pendingLeafRecoveryRequests: [],
            accountDeletions: ds.entries[cid].filter(e => e.deletedDid && e.seq > afterDeletion)};
          if (ds.overlap.reads.length === 1) {
            ds.overlap.started();
            await ds.overlap.hold;
          }
        }
        return reply(result);
      }
      case 'blue.catbird.chat.acknowledgeEntries': {
        const a = JSON.parse(text);
        ds.acks++;
        ds.acked[`${a.conversationId} ${a.actorDeviceId}`] = a.upToSeq;
        return reply({});
      }
      case 'blue.catbird.chat.submitTransition': {
        if (b?.$type === 'blue.catbird.chat.defs#commitTransitionBody' &&
            (b.manifest?.participantChanges?.length || 0) > 0) {
          return reply({error: 'InvalidRequest',
            message: 'generic commitTransitionBody must not carry participantChanges'}, 400);
        }
        const cid = (b.next || b.prior).conversationId;
        const roster = ds.participants[cid];
        if (roster) {
          if (b?.$type === 'blue.catbird.chat.defs#commitTransitionBody') {
            for (const lc of b.manifest?.leafChanges || []) {
              if (lc.$type === 'blue.catbird.chat.defs#removeLeaf') {
                const row = roster.find((p) => p.userDid === lc.userDid);
                if (row && row.leafCount > 0) row.leafCount -= 1;
              }
            }
          } else if (b?.$type === 'blue.catbird.chat.defs#policyTransitionBody') {
            for (const pc of b.participantChanges || []) {
              if (pc.$type === 'blue.catbird.chat.defs#removeParticipant') {
                const row = roster.find((p) => p.userDid === pc.userDid);
                if (row && row.leafCount > 0) {
                  return reply({error: 'InvalidRequest',
                    message: 'cannot remove participant with active leaves'}, 400);
                }
              }
            }
            for (const pc of b.participantChanges || []) {
              if (pc.$type === 'blue.catbird.chat.defs#addParticipant') {
                roster.push({userDid: pc.userDid, role: pc.role || 'member',
                  status: pc.status || 'pending', leafCount: 0});
              } else if (pc.$type === 'blue.catbird.chat.defs#removeParticipant') {
                const idx = roster.findIndex((p) => p.userDid === pc.userDid);
                if (idx >= 0) roster.splice(idx, 1);
              } else if (pc.$type === 'blue.catbird.chat.defs#changeParticipantRole') {
                const row = roster.find((p) => p.userDid === pc.userDid);
                if (row) row.role = pc.role;
              }
            }
          }
        }
        if (ds.failNextTransitionWithStale > 0) {
          ds.failNextTransitionWithStale--;
          return reply({error: 'StaleCoordinates', message: 'stale stateVersion'}, 409);
        }
        const entry = transition(text);
        if (ds.loseTransition > 0) {
          ds.loseTransition--;
          throw new TypeError('submitTransition response lost');
        }
        return reply({coordinates: entry.signedRequest.body.next, entry, welcomes: []});
      }
      case 'blue.catbird.chat.acceptConversation': {
        const sequencerDid = ds.nextAcceptanceSequencer;
        ds.nextAcceptanceSequencer = null;
        const entry = transition(text, sequencerDid);
        const answerEntry = ds.nextAcceptanceEntry || entry;
        ds.nextAcceptanceEntry = null;
        return reply({coordinates: entry.signedRequest.body.next, entry: answerEntry, recovery: openRecovery(b)});
      }
      case 'blue.catbird.chat.acknowledgeWelcome': ds.welcomeAcks.push(b); return reply({});
      case 'blue.catbird.chat.getConversations':
        return reply({items: ds.inventory[device] || [], hasMore: false});
      case 'blue.catbird.chat.getPendingWelcomes':
        return reply({items: ds.welcomes[device] || [], hasMore: false});
      // Requests mls-ds lists to a device as its own; a fulfiller never takes work from here.
      case 'blue.catbird.chat.getLeafRecoveryInbox':
        return reply({items: ds.inbox[device] || [], hasMore: false});
      case 'blue.catbird.chat.getConversationState': {
        const cid = url.searchParams.get('conversationId');
        // The lexicon requires `participants`; a conversation with no fixture serves none.
        const state = {conversationId: cid, coordinates: ds.coords[cid],
          participants: ds.participants[cid] || []};
        return reply({state,
          pendingLeafRecoveryRequests: ds.recoveries[cid] || []});
      }
      default: return reply({error: 'NotFound', message: nsid}, 404);
    }
  };
}
export function openConversation(cid) { ds.seq[cid] = 1; ds.entries[cid] = []; }
export function holdNextSend() { ds.hold += 1; }
export function loseNextSendResponse() { ds.lose += 1; }
export function deliverHeld() { for (const text of ds.held.splice(0)) sequence(text); }
export function refuseEverySend(refuse) { ds.refuse = refuse; }
export function enforceSendOrder(enforce) { ds.enforce = enforce; }
// Later receipts are signed by `#mls-receipt-<generation>`; earlier methods stay published.
export function useReceiptKey(generation) { ds.keyGeneration = generation; }
export function appendEntry(cid, entry) {
  const e = JSON.parse(entry);
  e.seq = ++ds.seq[cid];
  if (e.signedRequest && !e.sequencerReceipt) {
    const body = e.signedRequest.body;
    const control = e.$type !== 'blue.catbird.chat.defs#applicationEntry';
    const coordinate = body.next || body.successor || body.retired || body.prior;
    // Deliberately malformed fixtures have no receipt-binding fields.
    if ((!control && body.messageId) || (control && coordinate)) {
      e.sequencerReceipt = JSON.parse(receiptFor(JSON.stringify({
        body, seq: e.seq, entryId: e.entryId, control,
        keyGeneration: ds.keyGeneration})));
    }
  }
  ds.entries[cid].push(e);
  return e.seq;
}
// Remove and return one entry to model a delivery service dropping a tail row.
export function observeRoomOverlap(cid) {
  const entered = Promise.withResolvers(), hold = Promise.withResolvers();
  ds.overlap = {cid, reads: [], started: entered.resolve, entered: entered.promise,
    release: hold.resolve, hold: hold.promise};
}
export function firstRoomRead() { return ds.overlap.entered; }
export function releaseRoomRead() { setTimeout(ds.overlap.release, 0); }
export function roomReadCursors() { return JSON.stringify(ds.overlap.reads); }

export function dropEntry(cid, seq) {
  const e = entryAt(cid, seq);
  ds.entries[cid] = ds.entries[cid].filter((x) => x.seq !== seq);
  return JSON.stringify(e);
}
// A receipt altered after signing: its signature no longer verifies.
export function tamperReceipt(cid, seq) { entryAt(cid, seq).sequencerReceipt.issuedAtMs += 1; }
// The `payloadPruned` projection `getEntries` serves once the ciphertext is pruned (O7).
export function pruneEntry(cid, seq) {
  const e = entryAt(cid, seq);
  const pruned = {$type: e.$type, conversationId: e.conversationId, entryId: e.entryId,
    payloadPruned: true, receivedAt: e.receivedAt, seq, sequencerReceipt: e.sequencerReceipt};
  ds.entries[cid][ds.entries[cid].indexOf(e)] = pruned;
}
// The same sequenced entry served again under the next seq.
export function replayEntry(cid, seq) {
  const e = structuredClone(entryAt(cid, seq));
  e.seq = ++ds.seq[cid];
  ds.entries[cid].push(e);
  return e.seq;
}
export function dsSends() { return JSON.stringify(ds.sends); }
export function ackCount() { return ds.acks; }
export function repoReadAuth() { return JSON.stringify(ds.repoReadAuth); }
export function loseNextTransition() { ds.loseTransition += 1; }
export function failNextTransitionWithStale() { ds.failNextTransitionWithStale = (ds.failNextTransitionWithStale || 0) + 1; }
export function serveInventory(device, items) { ds.inventory[device] = JSON.parse(items); }
export function nextAcceptanceSequencer(did) { ds.nextAcceptanceSequencer = did; }
export function replayNextAcceptance(entry) { ds.nextAcceptanceEntry = JSON.parse(entry); }
export function serveWelcomes(device, items) { ds.welcomes[device] = JSON.parse(items); }
export function serveInbox(device, items) { ds.inbox[device] = JSON.parse(items); }
// The leaf recoveries `getConversationState` lists for `cid`, replacing what it listed.
export function serveRecoveries(cid, items) { ds.recoveries[cid] = JSON.parse(items); }
export function recoveriesJson(cid) { return JSON.stringify(ds.recoveries[cid] || []); }
// One of `device`'s enrolled KeyPackages, no longer reservable by mls-ds.
export function takeKeyPackage(device) { return JSON.stringify(ds.kps[device].shift()); }
// The highest seq `device` acknowledged in `cid`, 0 before any.
export function ackedUpTo(cid, device) { return ds.acked[`${cid} ${device}`] || 0; }
// `device` joined later: it reads only the entries from `seq` on.
export function readableFrom(device, seq) { ds.floor[device] = seq; }
// Serve `entry` at its own seq, replacing the entry there.
export function setEntry(cid, entry) {
  const e = JSON.parse(entry);
  ds.entries[cid] = ds.entries[cid].filter((x) => x.seq !== e.seq).concat([e])
    .sort((x, y) => x.seq - y.seq);
}
export function entryJson(cid, seq) { return JSON.stringify(entryAt(cid, seq)); }
export function dsTransitions() { return JSON.stringify(ds.transitions); }
export function serveParticipants(cid, items) { ds.participants[cid] = JSON.parse(items); }
export function serveCoords(cid, coords) { ds.coords[cid] = JSON.parse(coords); }
export function welcomeAcks() { return JSON.stringify(ds.welcomeAcks); }
"#)]
extern "C" {
    fn installDs(
        receipt: &js_sys::Function,
        repo_op: &js_sys::Function,
        did_doc: &str,
        cross_home_did_doc: &str,
    );
    fn observeRoomOverlap(cid: &str);
    fn firstRoomRead() -> js_sys::Promise;
    fn releaseRoomRead();
    fn roomReadCursors() -> String;
    fn openConversation(cid: &str);
    fn holdNextSend();
    fn loseNextSendResponse();
    fn deliverHeld();
    fn refuseEverySend(refuse: bool);
    fn enforceSendOrder(enforce: bool);
    fn useReceiptKey(generation: u32);
    fn appendEntry(cid: &str, entry: &str) -> u32;
    fn dropEntry(cid: &str, seq: u32) -> String;
    fn tamperReceipt(cid: &str, seq: u32);
    fn pruneEntry(cid: &str, seq: u32);
    fn replayEntry(cid: &str, seq: u32) -> u32;
    fn dsSends() -> String;
    fn ackCount() -> u32;
    fn repoReadAuth() -> String;
    fn loseNextTransition();
    fn failNextTransitionWithStale();
    fn serveInventory(device: &str, items: &str);
    fn nextAcceptanceSequencer(did: &str);
    fn replayNextAcceptance(entry: &str);
    fn serveWelcomes(device: &str, items: &str);
    fn serveInbox(device: &str, items: &str);
    fn serveRecoveries(cid: &str, items: &str);
    fn recoveriesJson(cid: &str) -> String;
    fn takeKeyPackage(device: &str) -> String;
    fn ackedUpTo(cid: &str, device: &str) -> u32;
    fn readableFrom(device: &str, seq: u32);
    fn setEntry(cid: &str, entry: &str);
    fn entryJson(cid: &str, seq: u32) -> String;
    fn dsTransitions() -> String;
    fn serveParticipants(cid: &str, items: &str);
    fn serveCoords(cid: &str, coords: &str);
    fn welcomeAcks() -> String;
}

const SEQUENCER: &str = common::DEFAULT_SEQUENCER;
const CROSS_HOME_DS: &str = "did:web:home-b.example.org";
const CIPHERSUITE: Ciphersuite = common::CIPHERSUITE;
const ALICE_DEVICE: &str = "00000000-0000-4000-8000-00000000a001";
const BOB_DEVICE: &str = "00000000-0000-4000-8000-00000000b001";
const CAROL_DEVICE: &str = "00000000-0000-4000-8000-00000000c001";
const DAVE_DEVICE: &str = "00000000-0000-4000-8000-00000000d001";
const ERIN_DEVICE: &str = "00000000-0000-4000-8000-00000000e001";

fn message_id(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

fn receipt_kid(generation: u64) -> String {
    receipt_kid_for(SEQUENCER, generation)
}

/// Rebind a fixture entry's `I13` receipt after a test deliberately re-signs its body.
fn with_current_receipt(mut entry: Value) -> Value {
    let control = entry["$type"] != "blue.catbird.chat.defs#applicationEntry";
    let request = json!({
        "body": entry["signedRequest"]["body"],
        "seq": entry["seq"],
        "entryId": entry["entryId"],
        "control": control,
        "keyGeneration": 1,
    });
    entry["sequencerReceipt"] = serde_json::from_str(&receipt_for(request.to_string())).unwrap();
    entry
}

/// The sequencer DID document retains every receipt method it ever signed with (G3).
fn install_ds() -> RestoreFetch {
    let guard = RestoreFetch::capture();
    let receipt = receipt_for_closure();
    let repo_op = pds_repo_op_closure();
    installDs(
        receipt.as_ref().unchecked_ref(),
        repo_op.as_ref().unchecked_ref(),
        &jwk_did_doc_for(SEQUENCER, 1..=2).to_string(),
        &jwk_did_doc_for(CROSS_HOME_DS, 1..=2).to_string(),
    );
    receipt.forget();
    repo_op.forget();
    guard
}

/// Enroll every member, then leave each account database the way `createGroup` and the
/// members' Welcome imports do: one MLS group at epoch 1, created by the first member and
/// holding every leaf, conversation at seq 1. Returns the members' clients, in order.
async fn group(members: &[(&str, &str)], cid: &str) -> Vec<WasmMlsClient> {
    for (did, device_id) in members {
        enroll(did, device_id).await;
    }
    let dbs: Vec<_> = members.iter().map(|(did, _)| account_db(did)).collect();
    {
        let ((creator, creator_device), joiners) = members.split_first().unwrap();
        let creator_signer = device_signer(&dbs[0]);
        let creator_mls = dbs[0].openmls_provider().unwrap();
        let packages: Vec<KeyPackage> = joiners
            .iter()
            .zip(&dbs[1..])
            .map(|((did, device_id), db)| {
                let signer = device_signer(db);
                KeyPackage::builder()
                    .leaf_node_capabilities(capabilities())
                    .build(
                        CIPHERSUITE,
                        &db.openmls_provider().unwrap(),
                        &signer,
                        credential(did, device_id, &signer),
                    )
                    .unwrap()
                    .key_package()
                    .clone()
            })
            .collect();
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
            credential(creator, creator_device, &creator_signer),
        )
        .unwrap();
        let (_, welcome, _) = group
            .add_members(&creator_mls, &creator_signer, &packages)
            .unwrap();
        group.merge_pending_commit(&creator_mls).unwrap();
        let welcome =
            MlsMessageIn::tls_deserialize_exact(welcome.tls_serialize_detached().unwrap()).unwrap();
        let MlsMessageBodyIn::Welcome(welcome) = welcome.extract() else {
            panic!("expected a Welcome");
        };
        let join = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .wire_format_policy(openmls::group::PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .max_past_epochs(5)
            .sender_ratchet_configuration(
                catbird_mls::GroupConfig::default().sender_ratchet_configuration(),
            )
            .build();
        for db in &dbs[1..] {
            let mls = db.openmls_provider().unwrap();
            StagedWelcome::new_from_welcome(&mls, &join, welcome.clone(), None)
                .unwrap()
                .into_group(&mls)
                .unwrap();
        }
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
            creator,
            creator_device,
            1,
            creator_signer.public(),
            "",
            "",
            None,
        )
        .unwrap();
        for db in &dbs {
            let mls = db.openmls_provider().unwrap();
            let stored = MlsGroup::load(mls.storage(), &GroupId::from_slice(&group_id))
                .unwrap()
                .unwrap();
            let (gch, ctag) = chat_wire::compute_group_context_hash_and_tag(&stored, &mls).unwrap();
            let coordinates = canonical(
                &json!({
                    "conversationId": cid, "generation": 0, "stateVersion": 0,
                    "lifecycle": "active", "groupId": STANDARD.encode(&group_id),
                    "epoch": 1, "groupContextHash": STANDARD.encode(gch),
                    "confirmationTag": STANDARD.encode(ctag),
                }),
                cid,
            );
            db.write_tx(|tx| {
                tx.upsert_conversation(&ConversationRow {
                    conversation_id: cid.into(),
                    group_id: group_id.clone(),
                    generation: 0,
                    epoch: 1,
                    last_seq: 1,
                    sequencer_did: SEQUENCER.into(),
                    space_uri: None,
                    title: None,
                    unread_count: 0,
                    updated_at_ms: 0,
                })?;
                tx.put_account_meta(
                    &format!("conversation_coords:{cid}"),
                    &coordinates.to_string(),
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
    }
    drop(dbs);
    openConversation(cid);
    let mut clients = Vec::new();
    for (did, device_id) in members {
        clients.push(open(did, device_id).await);
    }
    clients
}

fn seed_roster_for_accounts(accounts: &[&str], cid: &str, admins: &[&str], members: &[&str]) {
    let mut roster = serde_json::Map::new();
    for &did in admins {
        roster.insert(
            did.to_owned(),
            json!({ "role": "admin", "status": "active" }),
        );
    }
    for &did in members {
        roster.insert(
            did.to_owned(),
            json!({ "role": "member", "status": "active" }),
        );
    }
    let encoded = Value::Object(roster).to_string();
    let key = chat_wire::conversation_roster_key(cid);
    for &acct in accounts {
        account_db(acct)
            .write_tx(|tx| tx.put_account_meta(&key, &encoded, 0))
            .unwrap();
    }
}

/// Alice and Bob's [`group`].
async fn conversation(alice: &str, bob: &str, cid: &str) -> (WasmMlsClient, WasmMlsClient) {
    let mut clients = group(&[(alice, ALICE_DEVICE), (bob, BOB_DEVICE)], cid)
        .await
        .into_iter();
    (clients.next().unwrap(), clients.next().unwrap())
}

/// The signed wrapper of `body` as `operation`, signed by `signer` as the device `body` names.
fn signed(operation: CanonicalOperation, mut body: Value, signer: &SignatureKeyPair) -> Value {
    body["keyId"] = json!(derive_key_id(signer.public()));
    let did = body["actorDid"].as_str().unwrap().to_owned();
    let device_id = body["actorDeviceId"].as_str().unwrap().to_owned();
    let prepared =
        chat_wire::sign_clean_chat_mutation(&did, &device_id, Some(1), operation, &body, signer)
            .unwrap();
    let mut request: Value = serde_json::from_slice(prepared.body.as_deref().unwrap()).unwrap();
    request["signedRequest"].take()
}

/// The entry `getEntries` serves at `seq` of `cid`.
fn entry_at(cid: &str, seq: u32) -> Value {
    serde_json::from_str(&entryJson(cid, seq)).unwrap()
}

/// `entry` with its signed body edited by `edit`, signed again by `signer` as `operation`.
fn resigned(
    entry: &Value,
    operation: CanonicalOperation,
    signer: &SignatureKeyPair,
    edit: impl FnOnce(&mut Value),
) -> Value {
    let mut entry = entry.clone();
    let mut body = entry["signedRequest"]["body"].take();
    edit(&mut body);
    entry["signedRequest"] = signed(operation, body, signer);
    with_current_receipt(entry)
}

/// `entry` altered after signing: its signature no longer verifies.
fn altered(entry: &Value) -> Value {
    let mut entry = entry.clone();
    entry["signedRequest"]["body"]["signedAt"] = json!("2026-11-07T00:00:00.000Z");
    entry
}

fn canonical(coordinate: &Value, cid: &str) -> Value {
    chat_wire::canonicalize_wire_coordinate(coordinate, Some(cid)).unwrap()
}
const RECEIPT_ABSENCE_KINDS: [&str; 3] = [
    "blue.catbird.chat.defs#metadataEntry",
    "blue.catbird.chat.defs#zeroLeafLeaveEntry",
    "blue.catbird.chat.defs#leaveCommitFulfillmentEntry",
];

fn receipt_absence_operation(kind: &str) -> CanonicalOperation {
    match kind {
        "blue.catbird.chat.defs#metadataEntry"
        | "blue.catbird.chat.defs#leaveCommitFulfillmentEntry" => {
            CanonicalOperation::SubmitTransition
        }
        "blue.catbird.chat.defs#zeroLeafLeaveEntry" => CanonicalOperation::RequestLeave,
        _ => unreachable!("receipt-absence fixture kind"),
    }
}

fn wire_fixture_value(value: &Value, schema: &Value, defs: &Value) -> Value {
    match schema["type"].as_str().expect("fixture schema type") {
        "ref" => {
            let name = schema["ref"].as_str().unwrap().strip_prefix('#').unwrap();
            wire_fixture_value(value, &defs[name], defs)
        }
        "union" => {
            let name = value["$type"]
                .as_str()
                .unwrap()
                .strip_prefix("blue.catbird.chat.defs#")
                .unwrap();
            assert!(schema["refs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reference| reference.as_str() == Some(&format!("#{name}"))));
            wire_fixture_value(value, &defs[name], defs)
        }
        "object" => Value::Object(
            value
                .as_object()
                .unwrap()
                .iter()
                .map(|(name, value)| {
                    let converted = if name == "$type" {
                        value.clone()
                    } else {
                        wire_fixture_value(value, &schema["properties"][name], defs)
                    };
                    (name.clone(), converted)
                })
                .collect(),
        ),
        "array" => Value::Array(
            value
                .as_array()
                .unwrap()
                .iter()
                .map(|item| wire_fixture_value(item, &schema["items"], defs))
                .collect(),
        ),
        "bytes" => {
            let marker = value.as_object().expect("semantic source bytes marker");
            let raw = if let Some(encoded) = marker.get("$bytesHex") {
                hex::decode(encoded.as_str().unwrap()).unwrap()
            } else {
                uuid::Uuid::parse_str(marker["$uuid"].as_str().unwrap())
                    .unwrap()
                    .as_bytes()
                    .to_vec()
            };
            json!(STANDARD.encode(raw))
        }
        "string" if value.is_object() => json!(value["$uuid"].as_str().unwrap()),
        "string" | "integer" | "boolean" => value.clone(),
        other => panic!("unsupported source schema {other}"),
    }
}

fn rewrite_conversation_ids(value: &mut Value, cid: &str) {
    match value {
        Value::Array(values) => {
            for value in values {
                rewrite_conversation_ids(value, cid);
            }
        }
        Value::Object(fields) => {
            for (key, value) in fields {
                if key == "conversationId" {
                    *value = if value.is_object() {
                        json!({ "$uuid": cid })
                    } else {
                        json!(cid)
                    };
                } else {
                    rewrite_conversation_ids(value, cid);
                }
            }
        }
        _ => {}
    }
}
fn rewrite_fixture_dids(value: &mut Value, actor: &str) {
    match value {
        Value::String(did) if did.starts_with("did:") => *did = actor.to_owned(),
        Value::Array(values) => {
            for value in values {
                rewrite_fixture_dids(value, actor);
            }
        }
        Value::Object(fields) => {
            for value in fields.values_mut() {
                rewrite_fixture_dids(value, actor);
            }
        }
        _ => {}
    }
}

fn receiptless_corpus_entry(
    kind: &str,
    cid: &str,
    actor: &str,
    device: &str,
    signer: &SignatureKeyPair,
) -> Value {
    let corpus: Value = serde_json::from_str(include_str!(
        "fixtures/mls_chat_control_fingerprint_source.json"
    ))
    .unwrap();
    let case = corpus["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["entryKind"] == kind)
        .unwrap_or_else(|| panic!("no control corpus case for {kind}"));
    let mut source_body = case["body"].clone();
    rewrite_conversation_ids(&mut source_body, cid);
    rewrite_fixture_dids(&mut source_body, actor);
    source_body["actorDid"] = json!(actor);
    source_body["actorDeviceId"] = json!(device);
    let lexicon: Value =
        serde_json::from_str(include_str!("../src/generated/blue.catbird.chat.defs.json")).unwrap();
    let body_name = source_body["$type"]
        .as_str()
        .unwrap()
        .strip_prefix("blue.catbird.chat.defs#")
        .unwrap();
    let body = wire_fixture_value(&source_body, &lexicon["defs"][body_name], &lexicon["defs"]);
    json!({
        "$type": kind,
        "entryId": case["entryId"],
        "conversationId": cid,
        "seq": 2,
        "receivedAt": case["receivedAt"],
        "signedRequest": signed(receipt_absence_operation(kind), body, signer),
    })
}

/// `account`'s stored coordinates of `cid`, canonical, from its closed database.
fn stored_coords(account: &str, cid: &str) -> Option<Value> {
    account_db(account)
        .backend()
        .get_account_meta(&format!("conversation_coords:{cid}"))
        .unwrap()
        .map(|raw| canonical(&serde_json::from_str(&raw).unwrap(), cid))
}
fn fork_marker(account: &str, cid: &str) -> Option<String> {
    account_db(account)
        .backend()
        .get_account_meta(&chat_wire::fork_detected_key(cid))
        .unwrap()
}

/// The current coordinate of `account`'s MLS group for `cid`, from its closed database, at
/// `stateVersion` 0 (no transition stored).
fn group_coords(account: &str, cid: &str) -> Value {
    let db = account_db(account);
    let group_id = db
        .backend()
        .get_conversation(cid)
        .unwrap()
        .unwrap()
        .group_id;
    let mls = db.openmls_provider().unwrap();
    let group = MlsGroup::load(mls.storage(), &GroupId::from_slice(&group_id))
        .unwrap()
        .unwrap();
    let (gch, tag) = chat_wire::compute_group_context_hash_and_tag(&group, &mls).unwrap();
    canonical(
        &json!({
            "conversationId": cid, "generation": 0, "stateVersion": 0, "lifecycle": "active",
            "groupId": STANDARD.encode(&group_id), "epoch": group.epoch().as_u64(),
            "groupContextHash": STANDARD.encode(gch), "confirmationTag": STANDARD.encode(tag),
        }),
        cid,
    )
}

async fn send(client: &WasmMlsClient, cid: &str, n: u32, text: &str) -> Result<MessageRow, String> {
    let row = client
        .send_message(cid.into(), message_id(n), text.into())
        .await
        .map_err(|error| catbird_mls_web::wasm_error::js_error_diagnostic(&error))?;
    Ok(serde_wasm_bindgen::from_value(row).unwrap())
}

/// `(sendCounter, outcome, ciphertext)` of every `sendMessage` the fixture saw for `n`.
fn attempts(n: u32) -> Vec<(u64, String, String)> {
    let sends: Vec<Value> = serde_json::from_str(&dsSends()).unwrap();
    sends
        .into_iter()
        .filter(|send| send["messageId"] == message_id(n))
        .map(|send| {
            let field = |name: &str| send[name].as_str().unwrap().to_owned();
            (
                send["sendCounter"].as_u64().unwrap(),
                field("outcome"),
                field("ciphertext"),
            )
        })
        .collect()
}

/// `(seq, displayed text)` of the timeline, oldest first; a gap row shows its notice key.
fn timeline(client: &WasmMlsClient, cid: &str) -> Vec<(i64, String)> {
    let mut rows: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(client.list_messages(cid.into(), None, 50).unwrap())
            .unwrap();
    rows.sort_by_key(|row| row.seq);
    rows.iter()
        .map(|row| {
            let payload: Value = serde_json::from_str(&row.plaintext_json).unwrap();
            (row.seq, payload["text"].as_str().unwrap().to_owned())
        })
        .collect()
}

fn conversation_row(client: &WasmMlsClient, cid: &str) -> ConversationRow {
    let rows: Vec<ConversationRow> =
        serde_wasm_bindgen::from_value(client.list_conversations(None, 10).unwrap()).unwrap();
    rows.into_iter()
        .find(|row| row.conversation_id == cid)
        .unwrap()
}

fn timeline_of(rows: &[(i64, &str)]) -> Vec<(i64, String)> {
    rows.iter()
        .map(|(seq, text)| (*seq, text.to_string()))
        .collect()
}
/// The three control kinds that previously had no client-side negative evidence each stop at
/// their missing I13 receipt before state, cursor, coordinate or acknowledgement changes.
#[wasm_bindgen_test]
async fn mandatory_control_kinds_require_receipts() {
    let _restore = install_ds();
    let (alice, bob) = (did("kindalice"), did("kindbob"));
    let cid = "00000000-0000-4000-8000-0000000c0022";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(bob_client);
    let signer = device_signer(&account_db(&bob));
    let initial_row = conversation_row(&alice_client, cid);
    drop(alice_client);
    let initial_coords = stored_coords(&alice, cid).unwrap();
    let mut alice_client = open(&alice, ALICE_DEVICE).await;

    for kind in RECEIPT_ABSENCE_KINDS {
        let entry = receiptless_corpus_entry(kind, cid, &bob, BOB_DEVICE, &signer);
        setEntry(cid, &entry.to_string());
        let error = catbird_mls_web::wasm_error::js_error_diagnostic(
            &alice_client.sync().await.expect_err(kind),
        );
        assert!(
            error.contains("missing sequencerReceipt"),
            "{kind} stopped before its I13 gate: {error}"
        );
        assert_eq!(
            conversation_row(&alice_client, cid),
            initial_row,
            "{kind} changed conversation state"
        );
        assert_eq!(ackedUpTo(cid, ALICE_DEVICE), 0, "{kind} was acknowledged");
        assert!(
            timeline(&alice_client, cid).is_empty(),
            "{kind} wrote a row"
        );
        drop(alice_client);
        assert_eq!(
            stored_coords(&alice, cid),
            Some(initial_coords.clone()),
            "{kind} changed coordinates"
        );
        alice_client = open(&alice, ALICE_DEVICE).await;
    }
}

/// The counter is reserved with the ratchet advance in one transaction and persists in
/// `account_meta`, so every signed send carries a strictly larger value, across a reopen too.
#[wasm_bindgen_test]
async fn send_counter_strictly_increases_across_sends_and_reopen() {
    let _restore = install_ds();
    let (alice, bob) = (did("counteralice"), did("counterbob"));
    let cid = "00000000-0000-4000-8000-0000000c0001";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    send(&bob_client, cid, 1, "one").await.unwrap();
    send(&bob_client, cid, 2, "two").await.unwrap();
    drop(bob_client);
    let bob_client = open(&bob, BOB_DEVICE).await;
    send(&bob_client, cid, 3, "three").await.unwrap();
    let counters: Vec<_> = (1..=3)
        .flat_map(attempts)
        .map(|(counter, outcome, _)| (counter, outcome))
        .collect();
    assert_eq!(
        counters,
        [(1, "accepted"), (2, "accepted"), (3, "accepted")].map(|(c, o)| (c, o.to_owned()))
    );
    alice_client.sync().await.unwrap();
    assert_eq!(
        timeline(&alice_client, cid),
        timeline_of(&[(2, "one"), (3, "two"), (4, "three")])
    );
}

/// A delivery service cannot move the cursor over a missing sequence. Peer counters need only
/// increase within an epoch: reservations may leave holes, but duplicates and rewinds are refused.
/// Restoring the dropped row proves the contiguous batch still applies.
///
/// Fail-before: sync rejected a valid counter jump that the sequencer accepts.
#[wasm_bindgen_test]
async fn sync_requires_contiguous_entry_seq_and_increasing_peer_send_counter() {
    let _restore = install_ds();
    let (alice, bob) = (did("contiguousalice"), did("contiguousbob"));
    let cid = "00000000-0000-4000-8000-0000000c0020";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    send(&bob_client, cid, 1, "one").await.unwrap();
    send(&bob_client, cid, 2, "two").await.unwrap();

    let dropped = dropEntry(cid, 2);
    let error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .sync()
            .await
            .expect_err("seq 3 cannot cover a missing seq 2"),
    );
    assert!(
        error.contains("non-contiguous conversation sequence"),
        "{error}"
    );
    assert_eq!(
        (
            conversation_row(&alice_client, cid).last_seq,
            ackedUpTo(cid, ALICE_DEVICE)
        ),
        (1, 0)
    );

    setEntry(cid, &dropped);
    alice_client.sync().await.expect("the contiguous batch");
    assert_eq!(
        (
            conversation_row(&alice_client, cid).last_seq,
            ackedUpTo(cid, ALICE_DEVICE)
        ),
        (3, 3)
    );

    drop(bob_client);
    let bob_db = account_db(&bob);
    let bob_signer = device_signer(&bob_db);
    bob_db
        .write_tx(|tx| tx.put_account_meta(&chat_wire::send_counter_key(cid), "3", 0))
        .unwrap();
    drop(bob_db);
    let bob_client = open(&bob, BOB_DEVICE).await;
    send(&bob_client, cid, 3, "counter four").await.unwrap();
    // Counters are monotone reservations, not a gap-free delivery sequence.
    alice_client
        .sync()
        .await
        .expect("peer sendCounter 2 -> 4 advances");
    assert_eq!(
        (
            conversation_row(&alice_client, cid).last_seq,
            ackedUpTo(cid, ALICE_DEVICE)
        ),
        (4, 4)
    );

    send(&bob_client, cid, 4, "counter five").await.unwrap();
    let genuine = entry_at(cid, 5);

    // Within an epoch, a duplicate or rewound positive sendCounter is recorded as evidence only
    // and never blocks delivery or lowers the high-water mark.
    setEntry(
        cid,
        &resigned(
            &genuine,
            CanonicalOperation::SendMessage,
            &bob_signer,
            |body| body["sendCounter"] = json!(4),
        )
        .to_string(),
    );
    alice_client
        .sync()
        .await
        .expect("duplicate counter is evidence only");
    assert_eq!(
        (
            conversation_row(&alice_client, cid).last_seq,
            ackedUpTo(cid, ALICE_DEVICE)
        ),
        (5, 5)
    );
    let peer_key = chat_wire::peer_send_counter_key(cid, 0, 1, &bob, BOB_DEVICE);

    send(&bob_client, cid, 5, "counter rewind").await.unwrap();
    let rewind_genuine = entry_at(cid, 6);
    setEntry(
        cid,
        &resigned(
            &rewind_genuine,
            CanonicalOperation::SendMessage,
            &bob_signer,
            |body| body["sendCounter"] = json!(3),
        )
        .to_string(),
    );
    alice_client
        .sync()
        .await
        .expect("rewound counter is also evidence only");
    assert_eq!(
        (
            conversation_row(&alice_client, cid).last_seq,
            ackedUpTo(cid, ALICE_DEVICE)
        ),
        (6, 6)
    );
    drop(alice_client);
    {
        let alice_backend = account_db(&alice);
        for (seq, label) in [(5, "duplicate"), (6, "rewind")] {
            let evidence = alice_backend
                .backend()
                .get_account_meta(&send_counter_gap_key(cid, seq))
                .unwrap();
            assert!(
                evidence.as_deref().is_some_and(|e| e.contains("regressed")),
                "{label} evidence: {evidence:?}"
            );
        }
        assert_eq!(
            alice_backend
                .backend()
                .get_account_meta(&peer_key)
                .unwrap()
                .as_deref(),
            Some("4")
        );
    }

    let alice_client = open(&alice, ALICE_DEVICE).await;
    send(&bob_client, cid, 6, "counter seven").await.unwrap();
    alice_client
        .sync()
        .await
        .expect("the genuine increasing counter applies");
    assert_eq!(
        (
            conversation_row(&alice_client, cid).last_seq,
            ackedUpTo(cid, ALICE_DEVICE)
        ),
        (7, 7)
    );
    drop(alice_client);
    {
        let alice_backend = account_db(&alice);
        assert_eq!(
            alice_backend
                .backend()
                .get_account_meta(&peer_key)
                .unwrap()
                .as_deref(),
            Some("7")
        );
    }
}

/// A conflicting application prior becomes durable fork evidence only after the actor is a
/// PDS-authorized current leaf and the application receipt verifies under its own `kid`, binding
/// this sender, conversation, entry, sequence and archive commitment. An outsider with a valid
/// PDS device and receipt, and a leaf with a forged receipt, are ordinary invalid entries and
/// write no marker. A valid leaf+receipt still records the fork. Restoring the genuine row applies.
#[wasm_bindgen_test]
async fn same_epoch_coordinate_mismatch_is_a_fork_not_an_aead_gap() {
    let _restore = install_ds();
    let (alice, bob, dave) = (did("forkalice"), did("forkbob"), did("forkdave"));
    let cid = "00000000-0000-4000-8000-0000000c0021";
    let (mut alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    send(&bob_client, cid, 1, "genuine").await.unwrap();
    drop(bob_client);
    enroll(&dave, DAVE_DEVICE).await;
    let genuine = entry_at(cid, 2);
    let (bob_signer, dave_signer) = (
        device_signer(&account_db(&bob)),
        device_signer(&account_db(&dave)),
    );
    let valid_fork = resigned(
        &genuine,
        CanonicalOperation::SendMessage,
        &bob_signer,
        |body| body["prior"]["groupContextHash"] = json!(STANDARD.encode([91_u8; 32])),
    );
    let outsider = resigned(
        &genuine,
        CanonicalOperation::SendMessage,
        &dave_signer,
        |body| {
            body["actorDid"] = json!(dave);
            body["actorDeviceId"] = json!(DAVE_DEVICE);
            body["prior"]["groupContextHash"] = json!(STANDARD.encode([91_u8; 32]));
        },
    );
    let mut forged_receipt = valid_fork.clone();
    forged_receipt["sequencerReceipt"]["signature"] = json!(STANDARD.encode([0_u8; 64]));

    let mut invalid_failures = Vec::new();
    for (case, entry, expected) in [
        (
            "a PDS-authorized outsider",
            outsider,
            "not an authorized active participant device",
        ),
        (
            "a leaf with a forged receipt",
            forged_receipt,
            "I13 sequencerReceipt verify failed",
        ),
    ] {
        setEntry(cid, &entry.to_string());
        let result = alice_client.sync().await;
        let failed = result.is_err();
        let error = result
            .err()
            .map(|error| catbird_mls_web::wasm_error::js_error_diagnostic(&error))
            .unwrap_or_else(|| "sync unexpectedly succeeded".to_owned());
        let cursor = (
            conversation_row(&alice_client, cid).last_seq,
            ackedUpTo(cid, ALICE_DEVICE),
        );
        let timeline_empty = timeline(&alice_client, cid).is_empty();
        drop(alice_client);
        let marker = fork_marker(&alice, cid);
        if !failed
            || !error.contains(expected)
            || error.contains("fork detected")
            || cursor != (1, 0)
            || !timeline_empty
            || marker.is_some()
        {
            invalid_failures.push(format!(
                "{case}: error={error}; cursor={cursor:?}; timeline_empty={timeline_empty}; marker={marker:?}"
            ));
        }
        if marker.is_some() {
            account_db(&alice)
                .write_tx(|tx| tx.delete_account_meta(&chat_wire::fork_detected_key(cid)))
                .unwrap();
        }
        alice_client = open(&alice, ALICE_DEVICE).await;
    }

    setEntry(cid, &valid_fork.to_string());
    let error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .sync()
            .await
            .expect_err("a current leaf with a valid receipt records the fork"),
    );
    assert!(error.contains("fork detected"), "{error}");
    assert_eq!(
        (
            conversation_row(&alice_client, cid).last_seq,
            ackedUpTo(cid, ALICE_DEVICE)
        ),
        (1, 0)
    );
    assert!(timeline(&alice_client, cid).is_empty());
    drop(alice_client);
    assert!(fork_marker(&alice, cid).is_some(), "fork marker");
    alice_client = open(&alice, ALICE_DEVICE).await;

    let tag_fork = resigned(
        &genuine,
        CanonicalOperation::SendMessage,
        &bob_signer,
        |body| body["prior"]["confirmationTag"] = json!(STANDARD.encode([92_u8; 32])),
    );
    setEntry(cid, &tag_fork.to_string());
    let error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .sync()
            .await
            .expect_err("a confirmation-tag divergence is also a fork"),
    );
    assert!(error.contains("fork detected"), "{error}");

    setEntry(cid, &genuine.to_string());
    alice_client.sync().await.expect("the genuine entry");
    assert_eq!(timeline(&alice_client, cid), timeline_of(&[(2, "genuine")]));
    assert_eq!(ackedUpTo(cid, ALICE_DEVICE), 2);
    assert!(
        invalid_failures.is_empty(),
        "{}",
        invalid_failures.join("\n")
    );
}

/// A send held in the network keeps its journal; after a newer send is sequenced, the caller's
/// retry resubmits those exact bytes, `mls-ds` refuses them (`StaleSend`), and the same message
/// id goes out once more as a fresh frame. A reservation alone does not advance the confirmed
/// counter, while each `StaleSend` proves that its counter is already covered by the sequencer.
/// The refused bytes are never sequenced, and a second `StaleSend` is returned rather than
/// retried. Every refusal discards its journal.
#[wasm_bindgen_test]
async fn stale_send_reencrypts_once_and_never_resubmits_refused_bytes() {
    let _restore = install_ds();
    let (alice, bob) = (did("stalealice"), did("stalebob"));
    let cid = "00000000-0000-4000-8000-0000000c0002";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    holdNextSend();
    send(&bob_client, cid, 1, "held").await.unwrap_err();
    send(&bob_client, cid, 2, "newer").await.unwrap();
    let row = send(&bob_client, cid, 1, "held")
        .await
        .expect("StaleSend re-encrypts the same message id");
    let held = attempts(1);
    assert_eq!(
        held.iter()
            .map(|(counter, outcome, _)| (*counter, outcome.as_str()))
            .collect::<Vec<_>>(),
        [(1, "held"), (1, "stale"), (2, "accepted")]
    );
    assert_eq!(
        held[0].2, held[1].2,
        "the retry resubmits the journaled bytes"
    );
    assert_ne!(
        held[2].2, held[0].2,
        "the refused bytes are never sequenced"
    );
    assert_eq!((row.message_id, row.seq), (message_id(1), 3));
    alice_client.sync().await.unwrap();
    assert_eq!(
        timeline(&alice_client, cid),
        timeline_of(&[(2, "newer"), (3, "held")])
    );

    refuseEverySend(true);
    let error = send(&bob_client, cid, 4, "refused").await.unwrap_err();
    assert!(error.contains("StaleSend"), "{error}");
    assert_eq!(
        attempts(4)
            .into_iter()
            .map(|(counter, outcome, _)| (counter, outcome))
            .collect::<Vec<_>>(),
        [(3, "stale"), (4, "stale")].map(|(c, o)| (c, o.to_owned())),
        "exactly one fresh re-encryption"
    );

    refuseEverySend(false);
    let row = send(&bob_client, cid, 4, "refused")
        .await
        .expect("a later retry goes out as a fresh frame");
    let tries = attempts(4);
    assert_eq!(
        tries
            .iter()
            .map(|(counter, outcome, _)| (*counter, outcome.as_str()))
            .collect::<Vec<_>>(),
        [(3, "stale"), (4, "stale"), (5, "accepted")]
    );
    assert!(
        tries[2].2 != tries[0].2 && tries[2].2 != tries[1].2,
        "refused bytes are never resubmitted"
    );
    assert_eq!((row.message_id, row.seq), (message_id(4), 4));
}

/// `mls-ds` sequenced a send whose response was lost. The accepted watermark is unchanged, so
/// the next message first uses the same candidate counter with a new sender generation.
/// `StaleSend` proves the lost send was accepted, and the fresh retry advances to the next counter.
#[wasm_bindgen_test]
async fn lost_send_response_never_reuses_the_reserved_generation() {
    let _restore = install_ds();
    let (alice, bob) = (did("lostalice"), did("lostbob"));
    let cid = "00000000-0000-4000-8000-0000000c0003";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    loseNextSendResponse();
    send(&bob_client, cid, 1, "response lost")
        .await
        .unwrap_err();
    send(&bob_client, cid, 2, "after the loss").await.unwrap();
    let lost = attempts(1);
    let after_loss = attempts(2);
    assert_eq!(lost[0].0, 1);
    assert_eq!(
        after_loss
            .iter()
            .map(|(counter, outcome, _)| (*counter, outcome.as_str()))
            .collect::<Vec<_>>(),
        [(1, "stale"), (2, "accepted")]
    );
    assert_ne!(
        lost[0].2, after_loss[0].2,
        "the next reservation uses a fresh sender generation"
    );
    assert_ne!(
        after_loss[0].2, after_loss[1].2,
        "the stale candidate is freshly encrypted at the confirmed counter"
    );
    alice_client.sync().await.unwrap();
    let expected = timeline_of(&[(2, "response lost"), (3, "after the loss")]);
    assert_eq!(timeline(&alice_client, cid), expected);
    bob_client.sync().await.unwrap();
    assert_eq!(timeline(&bob_client, cid), expected);
    assert_eq!(conversation_row(&bob_client, cid).last_seq, 3);
}

/// Seed 2323: a send held by the network was sequenced after ten newer sends from the same
/// device, beyond the receiver's sender-ratchet window (10). The receiver records a gap row and
/// evidence, advances its cursor and still applies the later Commit (Bob's signed removal of
/// Carol).
#[wasm_bindgen_test]
async fn undecryptable_current_epoch_entry_is_tombstoned_and_a_later_commit_applies() {
    let _restore = install_ds();
    let (alice, bob, carol) = (did("tombalice"), did("tombbob"), did("tombcarol"));
    let cid = "00000000-0000-4000-8000-0000000c0004";
    let members = [
        (alice.as_str(), ALICE_DEVICE),
        (bob.as_str(), BOB_DEVICE),
        (carol.as_str(), CAROL_DEVICE),
    ];
    let mut clients = group(&members, cid).await.into_iter();
    let (alice_client, bob_client) = (clients.next().unwrap(), clients.next().unwrap());
    drop((alice_client, bob_client, clients));
    seed_roster_for_accounts(&[&alice, &bob], cid, &[&alice, &bob], &[&carol]);
    let (alice_client, bob_client) = (
        open(&alice, ALICE_DEVICE).await,
        open(&bob, BOB_DEVICE).await,
    );
    // A `mls-ds` without the send-order rule sequences the late send.
    enforceSendOrder(false);
    holdNextSend();
    send(&bob_client, cid, 1, "late").await.unwrap_err();
    for n in 2..=11 {
        send(&bob_client, cid, n, &format!("newer {n}"))
            .await
            .unwrap();
    }
    deliverHeld();
    drop(bob_client);
    let bob_signer = device_signer(&account_db(&bob));
    let late = resigned(
        &entry_at(cid, 12),
        CanonicalOperation::SendMessage,
        &bob_signer,
        |body| body["sendCounter"] = json!(11),
    );
    setEntry(cid, &late.to_string());
    let bob_client = open(&bob, BOB_DEVICE).await;
    bob_client
        .remove_group_member(true, cid.into(), carol.clone())
        .await
        .unwrap();
    assert_eq!(
        entry_at(cid, 13)["$type"],
        "blue.catbird.chat.defs#commitEntry"
    );

    alice_client
        .sync()
        .await
        .expect("an undecryptable entry no longer stops sync");
    let mut expected: Vec<(i64, String)> = (2..=11).map(|n| (n, format!("newer {n}"))).collect();
    expected.push((12, chat_wire::UNDECRYPTABLE_MESSAGE_NOTICE.into()));
    assert_eq!(timeline(&alice_client, cid), expected);
    let rows: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(alice_client.list_messages(cid.into(), None, 50).unwrap())
            .unwrap();
    let gap = rows.iter().find(|row| row.seq == 12).unwrap();
    assert_eq!(
        (gap.message_id.as_str(), gap.sender_did.as_str(), gap.is_own),
        (message_id(1).as_str(), bob.as_str(), false)
    );
    assert_eq!(
        gap.plaintext_json,
        serde_json::to_string(&MLSMessagePayload::system(
            chat_wire::UNDECRYPTABLE_MESSAGE_NOTICE
        ))
        .unwrap()
    );
    let convo = conversation_row(&alice_client, cid);
    assert_eq!(
        (convo.last_seq, convo.epoch, convo.unread_count),
        (13, 2, 11),
        "cursor past the gap, Bob's Commit applied"
    );
    drop(alice_client);
    let evidence = account_db(&alice)
        .backend()
        .get_labyrinth_state(&chat_wire::undecryptable_evidence_key(cid, &message_id(1)))
        .unwrap()
        .expect("undecryptable evidence");
    let evidence: chat_wire::UndecryptableEntryEvidence =
        serde_json::from_slice(&evidence).unwrap();
    assert_eq!(
        (
            evidence.seq,
            evidence.epoch,
            evidence.reason.as_str(),
            evidence.sender_did.as_str(),
            evidence.sender_device_id.as_str(),
        ),
        (12, 1, "TooDistantInThePast", bob.as_str(), BOB_DEVICE)
    );
}

/// A v2 `accountDeletedEntry` the sequencer signs under `#mls-receipt-1`, or unsigned.
fn account_deletion_entry(cid: &str, deleted_did: &str, seq: u64, signed: bool) -> Value {
    account_deletion_entry_at(cid, deleted_did, seq, signed, "2026-11-07T12:00:00.000Z")
}

fn account_deletion_entry_at(
    cid: &str,
    deleted_did: &str,
    seq: u64,
    signed: bool,
    received_at: &str,
) -> Value {
    let entry_id = uuid::Uuid::new_v4().to_string();
    let mut entry = json!({
        "$type": "blue.catbird.chat.defs#accountDeletedEntry",
        "conversationId": cid, "deletedDid": deleted_did, "entryId": entry_id,
        "receivedAt": received_at, "sequencerDid": SEQUENCER, "seq": seq,
    });
    if signed {
        use p256::ecdsa::signature::Signer as _;
        let key_id = receipt_kid(1);
        let seq_text = seq.to_string();
        let mut transcript = b"catbird-mls-account-deletion-authority-v2\0".to_vec();
        let field = |bytes: &mut Vec<u8>, text: &str| {
            bytes.extend_from_slice(&(text.len() as u32).to_be_bytes());
            bytes.extend_from_slice(text.as_bytes());
        };
        field(&mut transcript, &key_id);
        transcript.extend_from_slice(b"catbird-mls-account-deletion-v1\0");
        for text in [
            SEQUENCER,
            cid,
            deleted_did,
            seq_text.as_str(),
            entry_id.as_str(),
            received_at,
        ] {
            field(&mut transcript, text);
        }
        let signature: p256::ecdsa::Signature = sequencer_key(1).sign(&transcript);
        let signature = signature.normalize_s().unwrap_or(signature);
        entry["sequencerAuthority"] = json!({
            "sequencerDid": SEQUENCER, "keyId": key_id,
            "signature": STANDARD.encode(signature.to_bytes()),
        });
    }
    entry
}

/// A complete account deletion signed by the enrolled device, its PDS, and the sequencer.
fn authorized_deletion_entry(cid: &str, did: &str, device: &str, seq: u64) -> Value {
    use openmls_traits::signatures::Signer as _;
    let key = device_signer(&account_db(did));
    let op = uuid::Uuid::new_v4().simple().to_string();
    let instant = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut entry = account_deletion_entry_at(cid, did, seq, true, &instant);
    let body = serde_json::to_vec(&json!({
        "operationId": op, "actorDeviceId": device,
        "endpointNsid": "blue.catbird.partridge.deleteAccountData",
        "payloadSha256": hex::encode(Sha256::digest(b"{}")), "signedAt": instant,
    }))
    .unwrap();
    let signature = key
        .sign(&[deletion_authority::WRITE_DOMAIN, &body].concat())
        .unwrap();
    entry["actorWrite"] = json!({
        "writeBody": STANDARD.encode(&body), "payloadBytes": STANDARD.encode(b"{}"),
        "signature": STANDARD.encode(signature)
    });
    let enrollment =
        chat_wire::build_pds_device_put_record_body_at(did, device, key.public(), &instant)
            .unwrap();
    let revocation = chat_wire::build_pds_device_revocation_create_record_body_at(
        did,
        device,
        device,
        &instant,
        &key,
        Some(&format!("deleteAccountData:{op}")),
    )
    .unwrap();
    for (field, record) in [("keyProof", enrollment), ("revocationProof", revocation)] {
        let write: Value = serde_json::from_slice(&record).unwrap();
        entry[field] = json!(pds_repo_op(
            "car".into(),
            did.into(),
            write["collection"].as_str().unwrap().into(),
            device.into(),
            write["record"].to_string()
        ));
    }
    entry
}

#[wasm_bindgen_test]
async fn overlapping_room_polls_apply_an_ordered_deletion_once() {
    let _restore = install_ds();
    let (alice, bob) = (did("overlapalice"), did("overlapbob"));
    let cid = "00000000-0000-4000-8000-0000000c0062";
    let (reader, sender) = conversation(&alice, &bob, cid).await;
    send(&sender, cid, 1, "erased by Bob").await.unwrap();
    let entry = entry_at(cid, 2);
    drop(sender);
    let deletion = authorized_deletion_entry(cid, &bob, BOB_DEVICE, 3);
    setEntry(cid, &deletion.to_string());
    let event = json!({"$type":"blue.catbird.chat.defs#messageAvailableEvent",
        "conversationId":cid,"seq":2,"entry":entry})
    .to_string();

    observeRoomOverlap(cid);
    let (focused, (joined, full, inline)) =
        futures_util::join!(reader.sync_conversation(cid.into()), async {
            wasm_bindgen_futures::JsFuture::from(firstRoomRead())
                .await
                .unwrap();
            releaseRoomRead();
            futures_util::join!(
                reader.sync_joined_conversations(),
                reader.sync(),
                reader.ingest_live_event(event)
            )
        });
    assert_eq!(focused.unwrap(), 2);
    assert_eq!(joined.unwrap(), 0);
    assert_eq!(full.unwrap(), 0);
    let live: Value = serde_wasm_bindgen::from_value(inline.unwrap()).unwrap();
    assert_eq!(live["applied"], 0);
    let reads: Vec<(i64, i64)> = serde_json::from_str(&roomReadCursors()).unwrap();
    assert_eq!(reads, vec![(1, 0), (3, 3), (3, 3)]);
    assert!(timeline(&reader, cid).is_empty());
    assert_eq!(conversation_row(&reader, cid).last_seq, 3);
    drop(reader);
    assert_eq!(
        account_db(&alice)
            .backend()
            .get_account_meta(&format!("deletions_cursor:{cid}"))
            .unwrap()
            .as_deref(),
        Some("3")
    );
}

#[wasm_bindgen_test]
async fn verified_deletions_purge_across_an_unreadable_gap_without_acknowledging_it() {
    let _restore = install_ds();
    let (alice, bob, carol) = (did("gapalice"), did("gapbob"), did("gapcarol"));
    let cid = "00000000-0000-4000-8000-0000000c0061";
    let mut clients = group(
        &[
            (&alice, ALICE_DEVICE),
            (&bob, BOB_DEVICE),
            (&carol, CAROL_DEVICE),
        ],
        cid,
    )
    .await
    .into_iter();
    let (reader, bob_client, carol_client) = (
        clients.next().unwrap(),
        clients.next().unwrap(),
        clients.next().unwrap(),
    );
    send(&bob_client, cid, 1, "Bob's old message")
        .await
        .unwrap();
    send(&carol_client, cid, 2, "Carol's old message")
        .await
        .unwrap();
    send(&reader, cid, 3, "surviving message").await.unwrap();
    reader.sync().await.unwrap();
    assert_eq!(conversation_row(&reader, cid).last_seq, 4);
    let ack = ackedUpTo(cid, ALICE_DEVICE);
    drop((reader, bob_client, carol_client));
    let coordinates = stored_coords(&alice, cid);
    // The home can no longer serve entries 5–6. An insufficient deletion for
    // Alice precedes two independently authorized erasures for the other members.
    for entry in [
        account_deletion_entry(cid, &alice, 7, true),
        authorized_deletion_entry(cid, &bob, BOB_DEVICE, 8),
        authorized_deletion_entry(cid, &carol, CAROL_DEVICE, 9),
    ] {
        setEntry(cid, &entry.to_string());
    }
    let reader = open(&alice, ALICE_DEVICE).await;
    for _ in 0..2 {
        let error = catbird_mls_web::wasm_error::js_error_diagnostic(
            &reader
                .sync()
                .await
                .expect_err("ordered delivery must still report the gap"),
        );
        assert!(error.contains("non-contiguous"), "{error}");
        assert_eq!(conversation_row(&reader, cid).last_seq, 4);
        assert_eq!(ackedUpTo(cid, ALICE_DEVICE), ack);
        assert_eq!(
            timeline(&reader, cid),
            timeline_of(&[(4, "surviving message")])
        );
    }
    drop(reader);
    assert_eq!(stored_coords(&alice, cid), coordinates);
    let reopened = open(&alice, ALICE_DEVICE).await;
    assert_eq!(
        timeline(&reopened, cid),
        timeline_of(&[(4, "surviving message")])
    );
}

/// Labyrinth archive is paused, so sync's queue flush leaves every queued row in place.
fn pause_archive(did: &str) {
    let db = account_db(did);
    let raw = db
        .backend()
        .get_labyrinth_state("status_json")
        .unwrap()
        .expect("enrollment writes the archive status");
    let mut status: Value = serde_json::from_slice(&raw).unwrap();
    status["backup_enabled"] = json!(false);
    db.write_tx(|tx| {
        tx.put_labyrinth_state("status_json", &serde_json::to_vec(&status).unwrap(), 0)
    })
    .unwrap();
}

#[wasm_bindgen_test]
async fn an_unpositioned_archive_item_holds_only_its_rooms_acknowledgment() {
    let _restore = install_ds();
    let (alice, bob) = (did("unknownseqalice"), did("unknownseqbob"));
    let affected = "00000000-0000-4000-8000-00000000ae01";
    let healthy = "00000000-0000-4000-8000-00000000ae02";
    drop(conversation(&alice, &bob, affected).await);
    drop(conversation(&alice, &bob, healthy).await);
    {
        let db = account_db(&alice);
        let raw = db
            .backend()
            .get_labyrinth_state("status_json")
            .unwrap()
            .unwrap();
        let mut status: Value = serde_json::from_slice(&raw).unwrap();
        status["backup_enabled"] = json!(true);
        status["archive_established"] = json!(true);
        db.write_tx(|tx| {
            tx.put_labyrinth_state("status_json", &serde_json::to_vec(&status).unwrap(), 0)?;
            tx.enqueue_labyrinth_item(&catbird_mls::storage::LabyrinthQueueRow {
                item_id: "00000000-0000-4000-8000-00000000ae03".into(),
                conversation_id: affected.into(),
                group_id_hex: "00".into(),
                seq: 0,
                payload_bytes: b"{}".to_vec(),
                created_at_ms: 1,
            })
        })
        .unwrap();
    }
    let reader = open(&alice, ALICE_DEVICE).await;
    reader.sync_joined_conversations().await.unwrap();
    reader
        .acknowledge_entries_up_to(affected.into(), 1)
        .await
        .unwrap();
    reader
        .acknowledge_entries_up_to(healthy.into(), 1)
        .await
        .unwrap();
    assert_eq!(ackedUpTo(affected, ALICE_DEVICE), 0);
    assert_eq!(ackedUpTo(healthy, ALICE_DEVICE), 1);
    drop(reader);
    assert_eq!(
        account_db(&alice)
            .backend()
            .list_labyrinth_queue(Some(affected), 10)
            .unwrap()
            .len(),
        1
    );
}

/// A batch whose receipts span a sequencer receipt-key rotation verifies each receipt under the
/// retained method its own `kid` names (G3). Fail-before: the whole batch reused the first
/// receipt's key, so the `#mls-receipt-2` entry failed and sync stopped there.
#[wasm_bindgen_test]
async fn a_batch_spanning_a_receipt_key_rotation_verifies_each_receipt_kid() {
    let _restore = install_ds();
    let (alice, bob) = (did("rotalice"), did("rotbob"));
    let cid = "00000000-0000-4000-8000-0000000c0005";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    send(&bob_client, cid, 1, "under key one").await.unwrap();
    useReceiptKey(2);
    send(&bob_client, cid, 2, "under key two").await.unwrap();
    alice_client
        .sync()
        .await
        .expect("each receipt verifies under its own kid");
    assert_eq!(
        timeline(&alice_client, cid),
        timeline_of(&[(2, "under key one"), (3, "under key two")])
    );
}

/// An undecryptable entry is tombstoned only once it proves itself without its plaintext: its
/// `I13` receipt must sequence exactly that entry. Fail-before: a gap row was written and the
/// cursor moved past an entry whose receipt was forged.
#[wasm_bindgen_test]
async fn an_undecryptable_entry_with_a_forged_receipt_is_never_tombstoned() {
    let _restore = install_ds();
    let (alice, bob) = (did("forgedgapalice"), did("forgedgapbob"));
    let cid = "00000000-0000-4000-8000-0000000c0006";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    enforceSendOrder(false);
    holdNextSend();
    send(&bob_client, cid, 1, "late").await.unwrap_err();
    for n in 2..=11 {
        send(&bob_client, cid, n, &format!("newer {n}"))
            .await
            .unwrap();
    }
    deliverHeld();
    drop(bob_client);
    let bob_signer = device_signer(&account_db(&bob));
    let late = resigned(
        &entry_at(cid, 12),
        CanonicalOperation::SendMessage,
        &bob_signer,
        |body| body["sendCounter"] = json!(11),
    );
    setEntry(cid, &late.to_string());
    tamperReceipt(cid, 12);
    let error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .sync()
            .await
            .expect_err("a forged receipt never records a gap"),
    );
    assert!(error.contains("I13"), "{error}");
    let expected: Vec<(i64, String)> = (2..=11).map(|n| (n, format!("newer {n}"))).collect();
    assert_eq!(timeline(&alice_client, cid), expected, "no gap row");
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 11);
}

/// A full application entry with its receipt removed is refused without state, cursor,
/// coordinate or acknowledgement change. A pruned entry keeps only its signed receipt, which
/// must sequence exactly that entry before the cursor passes it.
#[wasm_bindgen_test]
async fn a_pruned_entry_moves_the_cursor_only_under_its_verified_receipt() {
    let _restore = install_ds();
    let (alice, bob) = (did("prunealice"), did("prunebob"));
    let cid = "00000000-0000-4000-8000-0000000c0007";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(alice_client);
    let initial_coords = stored_coords(&alice, cid);
    let mut alice_client = open(&alice, ALICE_DEVICE).await;
    send(&bob_client, cid, 1, "pruned before delivery")
        .await
        .unwrap();
    let genuine = entry_at(cid, 2);
    let mut receiptless = genuine.clone();
    receiptless
        .as_object_mut()
        .unwrap()
        .remove("sequencerReceipt");
    setEntry(cid, &receiptless.to_string());
    alice_client
        .sync()
        .await
        .expect_err("a full application entry without its receipt");
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 1);
    assert_eq!(ackedUpTo(cid, ALICE_DEVICE), 0);
    assert!(timeline(&alice_client, cid).is_empty());
    drop(alice_client);
    assert_eq!(stored_coords(&alice, cid), initial_coords);
    alice_client = open(&alice, ALICE_DEVICE).await;

    setEntry(cid, &genuine.to_string());
    pruneEntry(cid, 2);
    alice_client
        .sync()
        .await
        .expect("a pruned entry under its receipt");
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 2);
    assert!(timeline(&alice_client, cid).is_empty());

    let forged = json!({
        "$type": "blue.catbird.chat.defs#applicationEntry",
        "entryId": message_id(2), "conversationId": cid,
        "payloadPruned": true, "receivedAt": "2026-11-07T00:00:00.000Z",
    });
    assert_eq!(appendEntry(cid, &forged.to_string()), 3);
    alice_client
        .sync()
        .await
        .expect_err("a pruned entry without its receipt");
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 2);
}

#[wasm_bindgen_test]
async fn live_catchup_after_archive_deletion_advances_without_plaintext() {
    use deletion_authority::{AppliedAccountDeletion, StoredAccountDeletion};
    let _restore = install_ds();
    let (alice, bob) = (did("latealice"), did("latebob"));
    let cid = "00000000-0000-4000-8000-00000000ea03";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    send(&bob_client, cid, 1, "old message").await.unwrap();
    drop(alice_client);
    let receipt = entry_at(cid, 2)["sequencerReceipt"].clone();
    let issued_at_ms = receipt["issuedAtMs"].as_i64().unwrap();
    let marker = StoredAccountDeletion::Signed(AppliedAccountDeletion {
        seq: 3,
        signed_at_ms: issued_at_ms,
        operation_id: "verified-by-archive".into(),
        actor_device_id: Some(BOB_DEVICE.into()),
    });
    account_db(&alice)
        .write_tx(|tx| {
            tx.put_labyrinth_state(
                &chat_wire::account_deletion_key(cid, &bob),
                &marker.encode().unwrap(),
                issued_at_ms,
            )
        })
        .unwrap();
    let alice_client = open(&alice, ALICE_DEVICE).await;
    alice_client.sync().await.unwrap();
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 2);
    assert!(timeline(&alice_client, cid).is_empty());
    drop(alice_client);
    let db = account_db(&alice);
    let key = format!("native.message:{cid}:{}", message_id(1));
    assert!(db.backend().get_labyrinth_state(&key).unwrap().is_none());
    assert!(db
        .backend()
        .list_labyrinth_queue(Some(cid), 10)
        .unwrap()
        .is_empty());
}

/// A stored message re-presented under another seq must prove that seq with its own receipt
/// against the retained evidence. Fail-before: any stored message id moved the cursor
/// unverified.
#[wasm_bindgen_test]
async fn a_stored_message_replayed_at_another_seq_never_moves_the_cursor() {
    let _restore = install_ds();
    let (alice, bob) = (did("replayalice"), did("replaybob"));
    let cid = "00000000-0000-4000-8000-0000000c0008";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    send(&bob_client, cid, 1, "once").await.unwrap();
    alice_client.sync().await.unwrap();
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 2);
    // A fresh device may reindex its archive before its live cursor catches up. The
    // smaller historical evidence still binds to the same genuine live receipt.
    drop(alice_client);
    account_db(&alice)
        .write_tx(|tx| {
            let key = format!("native.message:{cid}:{}", message_id(1));
            let mut evidence: Value =
                serde_json::from_slice(&tx.get_labyrinth_state(&key)?.unwrap())?;
            evidence.as_object_mut().unwrap().retain(|field, _| {
                matches!(
                    field.as_str(),
                    "message_id"
                        | "conversation_id"
                        | "labyrinth_frame_json"
                        | "frame_nonce_b64"
                        | "sequencer_receipt_json"
                        | "original_sender_attestation_json"
                        | "created_at_ms"
                )
            });
            tx.put_labyrinth_state(&key, &serde_json::to_vec(&evidence)?, 0)?;
            let mut convo = tx.get_conversation(cid)?.unwrap();
            convo.last_seq = 1;
            tx.upsert_conversation(&convo)
        })
        .unwrap();
    let alice_client = open(&alice, ALICE_DEVICE).await;
    alice_client.sync().await.unwrap();
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 2);
    assert_eq!(replayEntry(cid, 2), 3);
    let error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .sync()
            .await
            .expect_err("its receipt sequences seq 2, not 3"),
    );
    assert!(error.contains("I13"), "{error}");
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 2);
    assert_eq!(timeline(&alice_client, cid), timeline_of(&[(2, "once")]));
}

/// Without the conversation's MLS group there is no roster to authenticate an entry against:
/// the row reads none of its entries, so nothing is applied or acknowledged. Fail-before: the
/// entry counted as applied, the cursor moved and its seq was acknowledged to `mls-ds`.
#[wasm_bindgen_test]
async fn an_entry_without_its_mls_group_is_never_acknowledged() {
    let _restore = install_ds();
    let (alice, bob) = (did("nogroupalice"), did("nogroupbob"));
    let cid = "00000000-0000-4000-8000-0000000c0009";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    send(&bob_client, cid, 1, "unreadable here").await.unwrap();
    drop(alice_client);
    account_db(&alice)
        .write_tx(|tx| {
            let mut row = tx.get_conversation(cid)?.unwrap();
            row.group_id = vec![7; 32];
            tx.upsert_conversation(&row)
        })
        .unwrap();
    let alice_client = open(&alice, ALICE_DEVICE).await;
    // Its sync owes only Alice's own recovery request, from a state this fixture leaves without
    // coordinates: that request is never signed either.
    alice_client
        .sync()
        .await
        .expect_err("no group, nothing applied");
    assert_eq!(ackCount(), 0, "nothing acknowledged");
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 1);
}

/// Sequencer authority alone never authorizes deletion: missing or forged actor authority and
/// cross-conversation evidence remain quarantined, purge nothing, and hold the cursor.
#[wasm_bindgen_test]
async fn account_deletions_remain_quarantined_without_historical_nonrevocation() {
    let _restore = install_ds();
    let (alice, bob, carol) = (did("deletealice"), did("deletebob"), did("deletecarol"));
    let cid = "00000000-0000-4000-8000-0000000c000a";
    let other_cid = "00000000-0000-4000-8000-0000000c000f";
    let members = [
        (alice.as_str(), ALICE_DEVICE),
        (bob.as_str(), BOB_DEVICE),
        (carol.as_str(), CAROL_DEVICE),
    ];
    let mut clients = group(&members, cid).await.into_iter();
    let (alice_client, bob_client, carol_client) = (
        clients.next().unwrap(),
        clients.next().unwrap(),
        clients.next().unwrap(),
    );
    send(&bob_client, cid, 1, "from a living account")
        .await
        .unwrap();
    alice_client.sync().await.unwrap();

    let unsigned = account_deletion_entry(cid, &bob, 3, false);
    assert_eq!(appendEntry(cid, &unsigned.to_string()), 3);
    send(&carol_client, cid, 2, "after the deletion")
        .await
        .unwrap();
    alice_client
        .sync()
        .await
        .expect_err("malformed sequencer authority must stop sync");
    assert_eq!(
        timeline(&alice_client, cid),
        timeline_of(&[(2, "from a living account")])
    );
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 2);

    let signed = account_deletion_entry(cid, &bob, 3, true);
    setEntry(cid, &signed.to_string());
    alice_client
        .sync()
        .await
        .expect_err("a sequencer signature without actor authority remains quarantined");
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 2);
    drop(alice_client);
    let db = account_db(&alice);
    let evidence_key = deletion_authority::unverified_deletion_key(cid, &bob, 3);
    let evidence: UnverifiedAccountDeletion = serde_json::from_slice(
        &db.backend()
            .get_labyrinth_state(&evidence_key)
            .unwrap()
            .expect("unverified deletion evidence"),
    )
    .unwrap();
    assert_eq!(evidence.reason, UnverifiedDeletionReason::NoActorWrite);
    assert!(db
        .backend()
        .get_labyrinth_state(&chat_wire::account_deletion_key(cid, &bob))
        .unwrap()
        .is_none());
    drop(db);
    let alice_client = open(&alice, ALICE_DEVICE).await;

    let mut forged = account_deletion_entry(cid, &bob, 3, true);
    let write_body = serde_json::to_vec(&json!({
        "operationId": "0123456789abcdef0123456789abcdef",
        "actorDeviceId": BOB_DEVICE,
        "endpointNsid": "blue.catbird.partridge.deleteAccountData",
        "payloadSha256": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
        "signedAt": "2026-11-07T11:59:00.000Z",
    }))
    .unwrap();
    forged["actorWrite"] = json!({
        "writeBody": STANDARD.encode(write_body),
        "payloadBytes": STANDARD.encode(b"{}"),
        "signature": STANDARD.encode([0x55; 64]),
    });
    forged["keyProof"] = json!(STANDARD.encode([0x44; 32]));
    setEntry(cid, &forged.to_string());
    alice_client
        .sync()
        .await
        .expect_err("forged actor authority must remain quarantined");
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 2);
    assert_eq!(
        timeline(&alice_client, cid),
        timeline_of(&[(2, "from a living account")])
    );

    let elsewhere = account_deletion_entry(other_cid, &bob, 3, true);
    setEntry(cid, &elsewhere.to_string());
    let synced = alice_client
        .sync()
        .await
        .expect("cross-conversation deletion evidence advances cursor without purging");
    assert_eq!(synced, 2);
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 4);
    assert_eq!(
        timeline(&alice_client, cid),
        timeline_of(&[(2, "from a living account"), (4, "after the deletion")])
    );
    drop(alice_client);
    let db = account_db(&alice);
    let evidence: UnverifiedAccountDeletion = serde_json::from_slice(
        &db.backend()
            .get_labyrinth_state(&evidence_key)
            .unwrap()
            .expect("cross-conversation evidence"),
    )
    .unwrap();
    assert_eq!(evidence.reason, UnverifiedDeletionReason::OtherConversation);
}

/// Own-echo Commit labels are only a routing hint: the body must verify under this device's
/// signer before a Commit is skipped as already applied. Fail-before: an unsigned entry
/// labelled with Alice's device was skipped and moved her cursor.
#[wasm_bindgen_test]
async fn a_commit_only_labelled_as_an_own_echo_is_rejected() {
    let _restore = install_ds();
    let (alice, bob) = (did("echoalice"), did("echobob"));
    let cid = "00000000-0000-4000-8000-0000000c000b";
    let (alice_client, _bob_client) = conversation(&alice, &bob, cid).await;
    let forged = json!({
        "$type": "blue.catbird.chat.defs#commitEntry",
        "entryId": uuid::Uuid::new_v4().to_string(),
        "conversationId": cid,
        "signedRequest": {"body": {
            "$type": "blue.catbird.chat.defs#commitTransitionBody",
            "actorDid": alice, "actorDeviceId": ALICE_DEVICE,
            "commit": {"bytes": STANDARD.encode([0u8; 4])},
        }},
    });
    assert_eq!(appendEntry(cid, &forged.to_string()), 2);
    alice_client
        .sync()
        .await
        .expect_err("an unsigned own-echo label is not an own Commit");
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 1);
}

/// Device records are public: the session's bearer token never reaches the PDS a DID document
/// names, which may be a peer's. Fail-before: every `listRecords` carried the session bearer.
#[wasm_bindgen_test]
async fn pds_record_reads_never_carry_the_session_bearer() {
    let _restore = install_ds();
    let (alice, bob) = (did("beareralice"), did("bearerbob"));
    let cid = "00000000-0000-4000-8000-0000000c000c";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    send(&bob_client, cid, 1, "hello").await.unwrap();
    alice_client.sync().await.unwrap();
    let auth: Vec<Option<String>> = serde_json::from_str(&repoReadAuth()).unwrap();
    assert!(!auth.is_empty(), "sync read device records");
    assert!(auth.iter().all(Option::is_none), "{auth:?}");
}

/// A received peer message is queued as a witness copy carrying its verified frame nonce,
/// receipt and original-sender attestation, so pre-removal history never depends on its
/// sender flushing (G11). Fail-before: only a sender's own device ever queued a copy.
#[wasm_bindgen_test]
async fn a_received_peer_message_is_queued_as_a_witness_copy() {
    let _restore = install_ds();
    let (alice, bob) = (did("witnessalice"), did("witnessbob"));
    let cid = "00000000-0000-4000-8000-0000000c000d";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    send(&bob_client, cid, 1, "witness me").await.unwrap();
    drop(alice_client);
    pause_archive(&alice);
    let alice_client = open(&alice, ALICE_DEVICE).await;
    alice_client.sync().await.unwrap();
    drop(alice_client);
    let queued = account_db(&alice)
        .backend()
        .list_labyrinth_queue(Some(cid), 10)
        .unwrap();
    assert_eq!(
        queued
            .iter()
            .map(|row| (row.item_id.as_str(), row.seq))
            .collect::<Vec<_>>(),
        [(message_id(1).as_str(), 2)]
    );
    let witness: QueuedLabyrinthArchivePayload =
        serde_json::from_slice(&queued[0].payload_bytes).unwrap();
    assert_eq!(
        (witness.sender_did.as_str(), witness.seq),
        (bob.as_str(), 2)
    );
    assert!(
        witness.frame_nonce_b64.is_some()
            && witness.sequencer_receipt_json.is_some()
            && witness.original_sender_attestation_json.is_some(),
        "committed archive evidence"
    );
}

/// An entry sync cannot classify stops it there, below the cursor: an application entry
/// without a message id, an opening (`directRequestEntry`) past the cursor, and an entry of no
/// known kind, each followed by Bob's genuine message. Fail-before: each was skipped and the
/// later message moved the cursor past it.
#[wasm_bindgen_test]
async fn an_unclassifiable_entry_stops_sync_below_it() {
    let _restore = install_ds();
    let (alice, bob) = (did("unknownalice"), did("unknownbob"));
    let cid = "00000000-0000-4000-8000-0000000c000e";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    let received_at = "2026-11-07T00:00:00.000Z";
    let cases = [
        (
            "an application entry without a message id",
            json!({
                "$type": "blue.catbird.chat.defs#applicationEntry", "seq": 2,
                "conversationId": cid, "receivedAt": received_at,
                "signedRequest": {"body": {"$type": "blue.catbird.chat.defs#applicationSendBody"}},
            }),
        ),
        (
            "an opening past the cursor",
            json!({
                "$type": "blue.catbird.chat.defs#directRequestEntry", "seq": 2,
                "entryId": message_id(9), "conversationId": cid, "receivedAt": received_at,
                "signedRequest": {"body": {
                    "$type": "blue.catbird.chat.defs#directRequestPublicationBody",
                }},
            }),
        ),
        (
            "an entry of no known kind",
            json!({
                "$type": "blue.catbird.chat.defs#mysteryEntry", "seq": 2,
                "entryId": message_id(9), "conversationId": cid, "receivedAt": received_at,
            }),
        ),
    ];
    assert_eq!(appendEntry(cid, &cases[0].1.to_string()), 2);
    send(&bob_client, cid, 1, "after it").await.unwrap();
    for (case, entry) in cases {
        setEntry(cid, &entry.to_string());
        alice_client.sync().await.expect_err(case);
        assert_eq!(conversation_row(&alice_client, cid).last_seq, 1, "{case}");
        assert!(timeline(&alice_client, cid).is_empty(), "{case}");
    }
}

/// A peer Commit applies only from its verified signed body and `I13` receipt: the receipt is
/// present, signed, bound to this entry's seq and request digest; the body verifies under its
/// actor's current leaf; the MLS Commit is that very leaf's; and its signed `next` names the
/// merged local state one `stateVersion` on. Missing, forged and wrong-seq receipts, a body
/// altered after signing, another leaf's signature and a skipped state version all leave Alice
/// at seq 1. The genuine entry then merges. Fail-before: control entries needed no receipt and
/// sync processed whatever Commit an entry carried.
#[wasm_bindgen_test]
async fn a_peer_commit_applies_only_from_its_verified_body() {
    let _restore = install_ds();
    let (alice, bob, carol) = (did("commitalice"), did("commitbob"), did("commitcarol"));
    let cid = "00000000-0000-4000-8000-0000000c000f";
    let members = [
        (alice.as_str(), ALICE_DEVICE),
        (bob.as_str(), BOB_DEVICE),
        (carol.as_str(), CAROL_DEVICE),
    ];
    let mut clients = group(&members, cid).await.into_iter();
    let (alice_client, bob_client) = (clients.next().unwrap(), clients.next().unwrap());
    drop((alice_client, bob_client, clients));
    seed_roster_for_accounts(&[&alice, &bob], cid, &[&alice, &bob], &[&carol]);
    let (alice_client, bob_client) = (
        open(&alice, ALICE_DEVICE).await,
        open(&bob, BOB_DEVICE).await,
    );
    bob_client
        .remove_group_member(true, cid.into(), carol.clone())
        .await
        .unwrap();
    drop(bob_client);
    let genuine = entry_at(cid, 2);
    let mut missing_receipt = genuine.clone();
    missing_receipt
        .as_object_mut()
        .unwrap()
        .remove("sequencerReceipt");
    let mut forged_receipt = genuine.clone();
    forged_receipt["sequencerReceipt"]["signature"] = json!(STANDARD.encode([0_u8; 64]));
    let mut wrong_seq_receipt = genuine.clone();
    wrong_seq_receipt["sequencerReceipt"] = serde_json::from_str(&receipt_for(
        json!({
            "body": genuine["signedRequest"]["body"],
            "seq": 3,
            "entryId": genuine["entryId"],
            "control": true,
            "keyGeneration": 1,
        })
        .to_string(),
    ))
    .unwrap();
    for (case, entry) in [
        ("missing I13 receipt", missing_receipt),
        ("forged I13 receipt", forged_receipt),
        ("I13 receipt bound to another seq", wrong_seq_receipt),
    ] {
        setEntry(cid, &entry.to_string());
        let error = catbird_mls_web::wasm_error::js_error_diagnostic(
            &alice_client.sync().await.expect_err(case),
        );
        assert!(error.contains("I13"), "{case}: {error}");
        assert_eq!(
            (
                conversation_row(&alice_client, cid).epoch,
                conversation_row(&alice_client, cid).last_seq
            ),
            (1, 1),
            "{case}"
        );
        assert_eq!(ackedUpTo(cid, ALICE_DEVICE), 0, "{case}");
    }
    let (bob_signer, carol_signer) = (
        device_signer(&account_db(&bob)),
        device_signer(&account_db(&carol)),
    );
    let carols = resigned(
        &genuine,
        CanonicalOperation::SubmitTransition,
        &carol_signer,
        |body| {
            body["actorDid"] = json!(carol);
            body["actorDeviceId"] = json!(CAROL_DEVICE);
        },
    );
    let skipping = resigned(
        &genuine,
        CanonicalOperation::SubmitTransition,
        &bob_signer,
        |body| body["next"]["stateVersion"] = json!(2),
    );
    for (case, entry) in [
        ("altered after signing", altered(&genuine)),
        ("Bob's Commit in Carol's body", carols),
        ("a next two versions on", skipping),
    ] {
        setEntry(cid, &entry.to_string());
        alice_client.sync().await.expect_err(case);
        let row = conversation_row(&alice_client, cid);
        assert_eq!((row.epoch, row.last_seq), (1, 1), "{case}");
    }
    setEntry(cid, &genuine.to_string());
    alice_client.sync().await.unwrap();
    let row = conversation_row(&alice_client, cid);
    assert_eq!((row.epoch, row.last_seq), (2, 2));
    drop(alice_client);
    assert_eq!(
        stored_coords(&alice, cid),
        Some(canonical(&genuine["signedRequest"]["body"]["next"], cid))
    );
}

/// A policy entry applies only under a current leaf, one `stateVersion` on. Alice invites
/// Dave; Bob is served her policy altered after signing, signed by Dave (no leaf), and re-signed
/// with a `next` two versions on: each fails his sync with his cursor at 1 and his initial
/// coordinates unchanged. The genuine policy then writes its signed `next`. Fail-before: any
/// policy entry moved the cursor and none wrote its coordinates.
#[wasm_bindgen_test]
async fn a_policy_entry_applies_only_under_a_current_leaf() {
    let _restore = install_ds();
    let (alice, bob, dave) = (did("policyalice"), did("policybob"), did("policydave"));
    let cid = "00000000-0000-4000-8000-0000000c0010";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(bob_client);
    seed_roster_for_accounts(&[&bob], cid, &[&alice], &[&bob]);
    let initial = stored_coords(&bob, cid);
    let bob_client = open(&bob, BOB_DEVICE).await;
    enroll(&dave, DAVE_DEVICE).await;
    alice_client
        .add_group_members(cid.into(), serde_wasm_bindgen::to_value(&[&dave]).unwrap())
        .await
        .unwrap();
    drop(alice_client);
    let genuine = entry_at(cid, 2);
    assert_eq!(genuine["$type"], "blue.catbird.chat.defs#policyEntry");
    let (alice_signer, dave_signer) = (
        device_signer(&account_db(&alice)),
        device_signer(&account_db(&dave)),
    );
    let daves = resigned(
        &genuine,
        CanonicalOperation::SubmitTransition,
        &dave_signer,
        |body| {
            body["actorDid"] = json!(dave);
            body["actorDeviceId"] = json!(DAVE_DEVICE);
        },
    );
    let skipping = resigned(
        &genuine,
        CanonicalOperation::SubmitTransition,
        &alice_signer,
        |body| body["next"]["stateVersion"] = json!(2),
    );
    for (case, entry) in [
        ("altered after signing", altered(&genuine)),
        ("signed by no leaf", daves),
        ("a next two versions on", skipping),
    ] {
        setEntry(cid, &entry.to_string());
        bob_client.sync().await.expect_err(case);
        assert_eq!(conversation_row(&bob_client, cid).last_seq, 1, "{case}");
    }
    drop(bob_client);
    assert_eq!(stored_coords(&bob, cid), initial);
    setEntry(cid, &genuine.to_string());
    let bob_client = open(&bob, BOB_DEVICE).await;
    bob_client.sync().await.unwrap();
    assert_eq!(conversation_row(&bob_client, cid).last_seq, 2);
    drop(bob_client);
    assert_eq!(
        stored_coords(&bob, cid),
        Some(canonical(&genuine["signedRequest"]["body"]["next"], cid))
    );
}

/// `inviter` invites a cross-home `invitee` to `cid`, standing at seq 1 (the policy entry at
/// seq 2), and `invitee`'s client on `device` accepts from its inventory (the participant
/// acceptance at seq 3), whereupon mls-ds lists the acceptance's add recovery.
async fn accept_invitation(inviter: &WasmMlsClient, invitee: &str, device: &str, cid: &str) {
    assert_ne!(CROSS_HOME_DS, SEQUENCER);
    enroll_at_home(invitee, device, CROSS_HOME_DS).await;
    inviter
        .add_group_members(
            cid.into(),
            serde_wasm_bindgen::to_value(&[invitee]).unwrap(),
        )
        .await
        .unwrap();
    let policy = entry_at(cid, 2);
    let body = &policy["signedRequest"]["body"];
    let pending = json!({
        "userDid": invitee, "status": "pending",
        "invitationProvenance": body["participantChanges"][0]["invitationProvenance"],
    });
    let state = json!({
        "conversationKind": "group", "sequencerDid": SEQUENCER,
        "coordinates": body["next"], "participants": [pending],
    });
    serveInventory(device, &json!([{ "state": state }]).to_string());
    open_at_home(invitee, device, CROSS_HOME_DS)
        .await
        .sync()
        .await
        .unwrap();
    serveInventory(device, "[]");
    let acceptance = entry_at(cid, 3);
    assert_eq!(
        acceptance["$type"],
        "blue.catbird.chat.defs#participantAcceptanceEntry"
    );
    assert_eq!(acceptance["sequencerReceipt"]["sequencerDid"], SEQUENCER);
}

/// Alice and Bob's conversation, in which Alice invites Dave and Dave accepts
/// ([`accept_invitation`]). Returns Bob's client.
async fn invitation_accepted(alice: &str, bob: &str, dave: &str, cid: &str) -> WasmMlsClient {
    let (alice_client, bob_client) = conversation(alice, bob, cid).await;
    accept_invitation(&alice_client, dave, DAVE_DEVICE, cid).await;
    bob_client
}

/// A participant acceptance applies only under its actor's PDS-authorized device, one
/// `stateVersion` on, and only when the invitation its signed provenance names verifies under
/// its inviter's device, its historical `I13` receipt and sequence, and names exactly that actor
/// and provenance. Bob's cursor already stands after Alice's policy, so missing, forged and
/// closure-crossing relabelled policy receipts are exercised only through the historical lookup.
/// Those, plus altered or wrongly attributed acceptances, fail with cursor, coordinates and
/// roster unchanged. The genuine pending invitation then succeeds.
///
/// Fail-before: the historical lookup ignored its invitation receipt, and an otherwise invalid
/// participant acceptance could move the cursor and coordinates.
#[wasm_bindgen_test]
async fn a_participant_acceptance_applies_only_under_its_verified_invitation() {
    let _restore = install_ds();
    let (alice, bob, dave, erin) = (
        did("acceptalice"),
        did("acceptbob"),
        did("acceptdave"),
        did("accepterin"),
    );
    let cid = "00000000-0000-4000-8000-0000000c0011";
    let bob_client = invitation_accepted(&alice, &bob, &dave, cid).await;
    drop(bob_client);
    let policy = entry_at(cid, 2);
    let policy_next = canonical(&policy["signedRequest"]["body"]["next"], cid);
    account_db(&bob)
        .write_tx(|tx| {
            let mut row = tx.get_conversation(cid)?.unwrap();
            row.last_seq = 2;
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(
                &format!("conversation_coords:{cid}"),
                &policy_next.to_string(),
                0,
            )
        })
        .unwrap();
    enroll(&erin, ERIN_DEVICE).await;
    let genuine = entry_at(cid, 3);
    let local_state = || {
        let db = account_db(&bob);
        let backend = db.backend();
        (
            backend.get_conversation(cid).unwrap().unwrap().last_seq,
            backend
                .get_account_meta(&format!("conversation_coords:{cid}"))
                .unwrap(),
            backend
                .get_account_meta(&chat_wire::conversation_roster_key(cid))
                .unwrap(),
            backend
                .get_account_meta(&chat_wire::leaf_recovery_authorization_key(cid))
                .unwrap(),
        )
    };
    let mut historical_missing = policy.clone();
    historical_missing
        .as_object_mut()
        .unwrap()
        .remove("sequencerReceipt");
    let mut historical_forged = policy.clone();
    historical_forged["sequencerReceipt"]["signature"] = json!(STANDARD.encode([9u8; 64]));
    let mut relabelled_after_closure = policy.clone();
    relabelled_after_closure["sequencerReceipt"] = serde_json::from_str(&receipt_for(
        json!({
            "body": policy["signedRequest"]["body"],
            "seq": 1,
            "entryId": policy["entryId"],
            "control": true,
            "keyGeneration": 1,
        })
        .to_string(),
    ))
    .unwrap();
    for (case, invitation, closed) in [
        (
            "missing historical invitation receipt",
            historical_missing,
            false,
        ),
        (
            "forged historical invitation receipt",
            historical_forged,
            false,
        ),
        (
            "invitation relabelled after closure",
            relabelled_after_closure,
            true,
        ),
    ] {
        setEntry(cid, &invitation.to_string());
        if closed {
            account_db(&bob)
                .write_tx(|tx| {
                    tx.put_account_meta(&chat_wire::invitation_closed_key(cid, &dave), "1", 0)
                })
                .unwrap();
        }
        let before = local_state();
        let bob_client = open(&bob, BOB_DEVICE).await;
        let error = catbird_mls_web::wasm_error::js_error_diagnostic(
            &bob_client.sync().await.expect_err(case),
        );
        drop(bob_client);
        assert!(error.contains("I13"), "{case}: {error}");
        assert_eq!(local_state(), before, "{case}");
        setEntry(cid, &policy.to_string());
        account_db(&bob)
            .write_tx(|tx| tx.delete_account_meta(&chat_wire::invitation_closed_key(cid, &dave)))
            .unwrap();
    }
    let mut missing_receipt = genuine.clone();
    missing_receipt
        .as_object_mut()
        .unwrap()
        .remove("sequencerReceipt");
    let (dave_signer, erin_signer) = (
        device_signer(&account_db(&dave)),
        device_signer(&account_db(&erin)),
    );
    let accept = CanonicalOperation::AcceptConversation;
    let uninvited = resigned(&genuine, accept, &erin_signer, |body| {
        body["actorDid"] = json!(erin);
        body["actorDeviceId"] = json!(ERIN_DEVICE);
    });
    let misattributed = resigned(&genuine, accept, &dave_signer, |body| {
        body["invitationProvenance"]["invitedByDid"] = json!(bob);
        body["invitationProvenance"]["invitedByDeviceId"] = json!(BOB_DEVICE);
    });
    let skipping = resigned(&genuine, accept, &dave_signer, |body| {
        body["next"]["stateVersion"] = json!(3);
    });
    let bob_client = open(&bob, BOB_DEVICE).await;
    for (case, entry) in [
        ("missing I13 receipt", missing_receipt),
        ("altered after signing", altered(&genuine)),
        ("an actor nobody invited", uninvited),
        ("another inviter's provenance", misattributed),
        ("a next two versions on", skipping),
    ] {
        setEntry(cid, &entry.to_string());
        bob_client.sync().await.expect_err(case);
        assert_eq!(conversation_row(&bob_client, cid).last_seq, 2, "{case}");
    }
    drop(bob_client);
    assert_eq!(stored_coords(&bob, cid), Some(policy_next));
    setEntry(cid, &genuine.to_string());
    // mls-ds lists no recovery for Dave here: the acceptance alone applies.
    serveRecoveries(cid, "[]");
    let bob_client = open(&bob, BOB_DEVICE).await;
    bob_client.sync().await.unwrap();
    assert_eq!(conversation_row(&bob_client, cid).last_seq, 3);
    drop(bob_client);
    assert_eq!(
        stored_coords(&bob, cid),
        Some(canonical(&genuine["signedRequest"]["body"]["next"], cid))
    );
}

/// mls-ds never makes a later joiner a recipient of control entries before it joined: when
/// a device's readable history starts after seq 1 and lacks the invitation, the acceptance's
/// device signature and coordinate step stand alone. Bob joined at seq 2 and reads from seq 3:
/// Dave's acceptance applies. Once his history reaches seq 1, an acceptance naming an invitation
/// that history lacks fails his sync. Fail-before: that acceptance applied unverified.
#[wasm_bindgen_test]
async fn a_later_joiner_takes_an_acceptance_whose_invitation_predates_its_history() {
    let _restore = install_ds();
    let (alice, bob, dave) = (did("joineralice"), did("joinerbob"), did("joinerdave"));
    let cid = "00000000-0000-4000-8000-0000000c0012";
    drop(invitation_accepted(&alice, &bob, &dave, cid).await);
    let policy = canonical(&entry_at(cid, 2)["signedRequest"]["body"]["next"], cid);
    account_db(&bob)
        .write_tx(|tx| {
            let mut row = tx.get_conversation(cid)?.unwrap();
            row.last_seq = 2;
            tx.upsert_conversation(&row)?;
            tx.put_account_meta(
                &format!("conversation_coords:{cid}"),
                &policy.to_string(),
                0,
            )
        })
        .unwrap();
    readableFrom(BOB_DEVICE, 3);
    let bob_client = open(&bob, BOB_DEVICE).await;
    bob_client
        .sync()
        .await
        .expect("its signature and step stand alone");
    assert_eq!(conversation_row(&bob_client, cid).last_seq, 3);

    readableFrom(BOB_DEVICE, 0);
    let creation = json!({
        "$type": "blue.catbird.chat.defs#creationEntry", "seq": 1,
        "entryId": uuid::Uuid::new_v4().to_string(), "conversationId": cid,
        "receivedAt": "2026-11-07T00:00:00.000Z",
    });
    setEntry(cid, &creation.to_string());
    let genuine = entry_at(cid, 3);
    let unknown = resigned(
        &genuine,
        CanonicalOperation::AcceptConversation,
        &device_signer(&account_db(&dave)),
        |body| {
            body["prior"] = body["next"].clone();
            body["next"]["stateVersion"] = json!(3);
            body["invitationProvenance"]["invitationTransitionId"] =
                json!(uuid::Uuid::new_v4().to_string());
        },
    );
    assert_eq!(appendEntry(cid, &unknown.to_string()), 4);
    bob_client
        .sync()
        .await
        .expect_err("history from seq 1 lacks the invitation");
    assert_eq!(conversation_row(&bob_client, cid).last_seq, 3);
}

/// A metadata entry applies only under a current leaf, one `stateVersion` on, and its snapshot
/// only from the verified body. Bob renames the conversation; Alice is served his entry altered
/// after signing, signed by Dave (no leaf), and re-signed two versions on: each fails her sync
/// with no title or snapshot, her initial coordinates unchanged and her cursor at 1. The genuine
/// entry then applies. Fail-before: any metadata entry applied its snapshot and coordinates
/// unverified.
#[wasm_bindgen_test]
async fn forged_metadata_never_changes_the_snapshot_or_coordinates() {
    let _restore = install_ds();
    let (alice, bob, dave) = (did("metaalice"), did("metabob"), did("metadave"));
    let cid = "00000000-0000-4000-8000-0000000c0013";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(alice_client);
    let initial = stored_coords(&alice, cid);
    let initial_snapshot = account_db(&alice)
        .backend()
        .get_account_meta(&format!("metadata_snapshot_json:{cid}"))
        .unwrap();
    assert!(initial_snapshot.is_some());
    let alice_client = open(&alice, ALICE_DEVICE).await;
    enroll(&dave, DAVE_DEVICE).await;
    bob_client
        .update_group_metadata(cid.into(), "renamed".into(), String::new())
        .await
        .unwrap();
    drop(bob_client);
    let genuine = entry_at(cid, 2);
    assert_eq!(genuine["$type"], "blue.catbird.chat.defs#metadataEntry");
    let (bob_signer, dave_signer) = (
        device_signer(&account_db(&bob)),
        device_signer(&account_db(&dave)),
    );
    let daves = resigned(
        &genuine,
        CanonicalOperation::SubmitTransition,
        &dave_signer,
        |body| {
            body["actorDid"] = json!(dave);
            body["actorDeviceId"] = json!(DAVE_DEVICE);
        },
    );
    let skipping = resigned(
        &genuine,
        CanonicalOperation::SubmitTransition,
        &bob_signer,
        |body| body["next"]["stateVersion"] = json!(2),
    );
    for (case, entry) in [
        ("altered after signing", altered(&genuine)),
        ("signed by no leaf", daves),
        ("a next two versions on", skipping),
    ] {
        setEntry(cid, &entry.to_string());
        alice_client.sync().await.expect_err(case);
        let row = conversation_row(&alice_client, cid);
        assert_eq!((row.title, row.last_seq), (None, 1), "{case}");
    }
    drop(alice_client);
    let snapshot = |account: &str| {
        account_db(account)
            .backend()
            .get_account_meta(&format!("metadata_snapshot_json:{cid}"))
            .unwrap()
    };
    assert_eq!(
        (stored_coords(&alice, cid), snapshot(&alice)),
        (initial, initial_snapshot)
    );
    setEntry(cid, &genuine.to_string());
    let alice_client = open(&alice, ALICE_DEVICE).await;
    alice_client.sync().await.unwrap();
    let row = conversation_row(&alice_client, cid);
    assert_eq!((row.title.as_deref(), row.last_seq), (Some("renamed"), 2));
    drop(alice_client);
    let body = &genuine["signedRequest"]["body"];
    assert_eq!(
        stored_coords(&alice, cid),
        Some(canonical(&body["next"], cid))
    );
    assert_eq!(
        snapshot(&alice).map(|raw| serde_json::from_str::<Value>(&raw).unwrap()),
        Some(body["metadataSnapshot"].clone())
    );
}

/// A verified close is applied as the terminal close: the MLS group and its journals are
/// erased, the signed `retired` coordinate and the closed marker written, the cursor moved and
/// nothing acknowledged; later syncs skip the conversation. A close retiring two versions on
/// fails Alice's sync first with nothing changed. Fail-before: a close only moved the cursor,
/// so the conversation was never closed on web.
#[wasm_bindgen_test]
async fn a_verified_close_is_applied_as_the_terminal_close() {
    let _restore = install_ds();
    let (alice, bob) = (did("closealice"), did("closebob"));
    let cid = "00000000-0000-4000-8000-0000000c0014";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(bob_client);
    let bob_signer = device_signer(&account_db(&bob));
    let prior = group_coords(&bob, cid);
    let close = |retired_version: i64| {
        let mut retired = prior.clone();
        retired["stateVersion"] = json!(retired_version);
        retired["lifecycle"] = json!("superseded");
        let transition = uuid::Uuid::new_v4().to_string();
        let body = json!({
            "$type": "blue.catbird.chat.defs#conversationCloseBody",
            "signatureDomain": "CATBIRD-CHAT-CLOSE\0",
            "transitionId": transition, "idempotencyKey": transition,
            "actorDid": bob, "actorDeviceId": BOB_DEVICE, "authGeneration": 1,
            "conversationKind": "group", "prior": prior, "retired": retired,
            "signedAt": chat_wire::now_rfc3339_millis(),
        });
        let entry = with_current_receipt(json!({
            "$type": "blue.catbird.chat.defs#conversationCloseEntry", "seq": 2,
            "entryId": transition, "conversationId": cid,
            "receivedAt": "2026-11-07T00:00:00.000Z",
            "signedRequest": signed(CanonicalOperation::CloseConversation, body, &bob_signer),
        }));
        (entry, retired)
    };
    let (skipping, _) = close(2);
    setEntry(cid, &skipping.to_string());
    alice_client
        .sync()
        .await
        .expect_err("a close retiring two versions on");
    let row = conversation_row(&alice_client, cid);
    assert_eq!((row.epoch, row.last_seq), (1, 1));

    let (genuine, retired) = close(1);
    setEntry(cid, &genuine.to_string());
    alice_client.sync().await.unwrap();
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 2);
    assert_eq!(
        alice_client.sync().await.unwrap(),
        0,
        "a closed conversation is skipped"
    );
    assert_eq!(ackCount(), 0, "nothing acknowledged");
    drop(alice_client);
    assert_eq!(stored_coords(&alice, cid), Some(retired));
    let db = account_db(&alice);
    assert_eq!(
        db.backend()
            .get_account_meta(&format!("conversation_closed:{cid}"))
            .unwrap()
            .as_deref(),
        Some("true")
    );
    let group_id = db
        .backend()
        .get_conversation(cid)
        .unwrap()
        .unwrap()
        .group_id;
    let mls = db.openmls_provider().unwrap();
    assert!(
        MlsGroup::load(mls.storage(), &GroupId::from_slice(&group_id))
            .unwrap()
            .is_none()
    );
}

/// An own Commit whose answer was lost is merged by its own echo only from its journal: with
/// the Commit unmerged locally and no journal, the echo fails sync and writes nothing (never a
/// `next` over an unmerged epoch); with the journal, the echo applies it and erases it.
/// Fail-before: the echo wrote its `next` and moved the cursor with the epoch unmerged.
#[wasm_bindgen_test]
async fn an_unmerged_own_commit_echo_applies_only_its_journal() {
    let _restore = install_ds();
    let (alice, bob) = (did("journalalice"), did("journalbob"));
    let cid = "00000000-0000-4000-8000-0000000c0015";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop((alice_client, bob_client));
    seed_roster_for_accounts(&[&alice], cid, &[&alice], &[&bob]);
    let initial = stored_coords(&alice, cid);
    let alice_client = open(&alice, ALICE_DEVICE).await;
    loseNextTransition();
    alice_client
        .remove_group_member(true, cid.into(), bob.clone())
        .await
        .unwrap_err();
    drop(alice_client);
    let transition = &entry_at(cid, 2)["signedRequest"]["body"]["transitionId"];
    let key = format!("commit_transition:{cid}:{}", transition.as_str().unwrap());
    let journal = account_db(&alice)
        .backend()
        .get_account_meta(&key)
        .unwrap()
        .expect("journaled before HTTP");
    account_db(&alice)
        .write_tx(|tx| tx.delete_account_meta(&key))
        .unwrap();
    let alice_client = open(&alice, ALICE_DEVICE).await;
    let error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .sync()
            .await
            .expect_err("an unmerged own Commit without its journal"),
    );
    assert!(error.contains("no recovery journal"), "{error}");
    let row = conversation_row(&alice_client, cid);
    assert_eq!((row.epoch, row.last_seq), (1, 1));
    drop(alice_client);
    assert_eq!(stored_coords(&alice, cid), initial);

    account_db(&alice)
        .write_tx(|tx| tx.put_account_meta(&key, &journal, 0))
        .unwrap();
    let alice_client = open(&alice, ALICE_DEVICE).await;
    alice_client.sync().await.unwrap();
    let row = conversation_row(&alice_client, cid);
    assert_eq!((row.epoch, row.last_seq), (2, 2));
    drop(alice_client);
    let next = &entry_at(cid, 2)["signedRequest"]["body"]["next"];
    assert_eq!(stored_coords(&alice, cid), Some(canonical(next, cid)));
    assert_eq!(
        account_db(&alice).backend().get_account_meta(&key).unwrap(),
        None
    );
}

/// Alice's leaf-recovery fulfillment is journaled before HTTP. Alice invites Carol, Carol
/// accepts, and Alice's sync fulfills the add her acceptance requested (seq 4) with its answer
/// lost: her own echo merges it from the journal, writes its signed `next` and erases the
/// journal. Fail-before: nothing was journaled, so the echo of the unmerged Commit failed her
/// sync for good.
#[wasm_bindgen_test]
async fn a_lost_fulfillment_answer_is_merged_by_its_own_echo() {
    let _restore = install_ds();
    let (alice, bob, carol) = (did("fulfillalice"), did("fulfillbob"), did("fulfillcarol"));
    let cid = "00000000-0000-4000-8000-0000000c0017";
    let (alice_client, _bob_client) = conversation(&alice, &bob, cid).await;
    accept_invitation(&alice_client, &carol, CAROL_DEVICE, cid).await;
    loseNextTransition();
    alice_client
        .sync()
        .await
        .expect_err("the fulfillment answer is lost");
    assert_eq!(conversation_row(&alice_client, cid).epoch, 1);
    alice_client.sync().await.unwrap();
    let row = conversation_row(&alice_client, cid);
    assert_eq!((row.epoch, row.last_seq), (2, 4));
    drop(alice_client);
    let fulfillment = entry_at(cid, 4);
    assert_eq!(
        fulfillment["$type"],
        "blue.catbird.chat.defs#leafRecoveryFulfillmentEntry"
    );
    let body = &fulfillment["signedRequest"]["body"];
    assert_eq!(
        stored_coords(&alice, cid),
        Some(canonical(&body["next"], cid))
    );
    let db = account_db(&alice);
    for key in [
        format!(
            "commit_transition:{cid}:{}",
            body["transitionId"].as_str().unwrap()
        ),
        format!("commit_transitions:{cid}"),
    ] {
        assert_eq!(db.backend().get_account_meta(&key).unwrap(), None, "{key}");
    }
}

/// A generic Welcome joins only as the verified Welcome of the signed leaf-recovery
/// fulfillment sequenced at its `transitionSeq`, at that fulfillment's signed `next`. Alice
/// invites Carol, Carol accepts and Alice fulfills her add (seq 4). Carol's pending Welcome view
/// first names seq 1, where no fulfillment is: nothing joins and nothing is acknowledged. Naming
/// seq 4, she joins at the fulfillment's signed `next` and acknowledges it, whatever
/// coordinates the view forges. Fail-before: the view's Welcome joined at once, at its forged
/// coordinates.
#[wasm_bindgen_test]
async fn a_generic_welcome_joins_only_as_its_verified_fulfillment() {
    let _restore = install_ds();
    let (alice, bob, carol) = (did("welcomealice"), did("welcomebob"), did("welcomecarol"));
    let cid = "00000000-0000-4000-8000-0000000c0016";
    let (alice_client, _bob_client) = conversation(&alice, &bob, cid).await;
    accept_invitation(&alice_client, &carol, CAROL_DEVICE, cid).await;
    alice_client.sync().await.unwrap();
    let fulfillment = entry_at(cid, 4);
    assert_eq!(
        fulfillment["$type"],
        "blue.catbird.chat.defs#leafRecoveryFulfillmentEntry"
    );
    let body = &fulfillment["signedRequest"]["body"];
    let next = canonical(&body["next"], cid);
    let mut forged = next.clone();
    forged["epoch"] = json!(7);
    let view = |transition_seq: u32| {
        json!([{
            "welcomeId": uuid::Uuid::new_v4().to_string(), "conversationId": cid,
            "transitionSeq": transition_seq, "coordinates": forged, "status": "pending",
            "opaqueWelcome": body["manifest"]["welcomeBundle"]["opaqueWelcome"],
            "recipientDid": carol, "recipientDeviceId": CAROL_DEVICE,
        }])
        .to_string()
    };
    let carol_client = open(&carol, CAROL_DEVICE).await;
    let joined = |client: &WasmMlsClient| {
        serde_wasm_bindgen::from_value::<Vec<ConversationRow>>(
            client.list_conversations(None, 10).unwrap(),
        )
        .unwrap()
    };
    serveWelcomes(CAROL_DEVICE, &view(1));
    carol_client.sync().await.unwrap();
    assert!(joined(&carol_client).is_empty(), "no fulfillment at seq 1");
    assert_eq!(welcomeAcks(), "[]");
    let genuine = fulfillment.clone();
    for fault in ["absent", "forged", "relabelled"] {
        let mut bad = genuine.clone();
        let transition_seq = match fault {
            "absent" => {
                bad["sequencerReceipt"] = Value::Null;
                4
            }
            "forged" => {
                bad["sequencerReceipt"]["signature"] = json!(STANDARD.encode([0_u8; 64]));
                4
            }
            "relabelled" => {
                bad["seq"] = json!(5);
                5
            }
            _ => unreachable!(),
        };
        setEntry(cid, &bad.to_string());
        serveWelcomes(CAROL_DEVICE, &view(transition_seq));
        assert_eq!(
            carol_client.sync().await.unwrap(),
            0,
            "{fault}: unverified Welcome reported as joined"
        );
        assert!(joined(&carol_client).is_empty(), "{fault}: installed group");
        assert_eq!(welcomeAcks(), "[]", "{fault}: acknowledged Welcome");
        if transition_seq == 5 {
            dropEntry(cid, 5);
        }
        setEntry(cid, &genuine.to_string());
    }

    serveWelcomes(CAROL_DEVICE, &view(4));
    carol_client.sync().await.unwrap();
    let row = conversation_row(&carol_client, cid);
    assert_eq!((row.last_seq, row.epoch), (4, 2));
    let acks: Vec<Value> = serde_json::from_str(&welcomeAcks()).unwrap();
    assert_eq!(acks.len(), 1);
    assert_eq!(canonical(&acks[0]["coordinates"], cid), next);
    drop(carol_client);
    assert_eq!(stored_coords(&carol, cid), Some(next));
}

/// One conversation's failing entry never stops another conversation's sync. Alice and Bob
/// share two groups; mls-ds serves Alice, in the first, Bob's genuine message and then one
/// altered after signing, and in the second Bob's genuine message. Alice's sync fails naming
/// only the first conversation, its cursor and acknowledgement at the genuine message before
/// the altered one; the second conversation's message applies and is acknowledged. The altered
/// entry keeps failing only its own conversation.
///
/// Fail-before (web `7be78145`): `sync_impl` returned at the first failing conversation (`?` on
/// `sync_conversation_entries`, itself returning before its acknowledgement), so that
/// conversation's verified prefix was never acknowledged and no later conversation was read.
#[wasm_bindgen_test]
async fn one_conversations_failing_entry_never_stops_another() {
    let _restore = install_ds();
    let (alice, bob) = (did("isolatealice"), did("isolatebob"));
    let (first, second) = (
        "00000000-0000-4000-8000-0000000c0018",
        "00000000-0000-4000-8000-0000000c0019",
    );
    drop(conversation(&alice, &bob, first).await);
    let (alice_client, bob_client) = conversation(&alice, &bob, second).await;
    send(&bob_client, first, 1, "genuine").await.unwrap();
    send(&bob_client, first, 2, "altered").await.unwrap();
    send(&bob_client, second, 3, "other").await.unwrap();
    setEntry(first, &altered(&entry_at(first, 3)).to_string());
    for _ in 0..2 {
        let error = catbird_mls_web::wasm_error::js_error_diagnostic(
            &alice_client
                .sync()
                .await
                .expect_err("the altered entry fails its conversation"),
        );
        assert!(
            error.starts_with("sync incomplete")
                && error.contains(&format!("conversation {first}: "))
                && !error.contains(second),
            "{error}"
        );
        let first_row = conversation_row(&alice_client, first);
        assert_eq!((first_row.last_seq, ackedUpTo(first, ALICE_DEVICE)), (2, 2));
        assert_eq!(
            timeline(&alice_client, first),
            timeline_of(&[(2, "genuine")])
        );
        let second_row = conversation_row(&alice_client, second);
        assert_eq!(
            (second_row.last_seq, ackedUpTo(second, ALICE_DEVICE)),
            (2, 2)
        );
        assert_eq!(
            timeline(&alice_client, second),
            timeline_of(&[(2, "other")])
        );
    }
}

/// A verified `resetActivationEntry` retires this device's old-generation leaf (`CHAT_PROTOCOL`
/// §6: every old leaf but the activator only closes), from exactly the state this device holds
/// and only under an active admin of its verified roster. Alice renames the conversation (seq 2)
/// and Bob syncs it; Alice then activates a reset (seq 3). With no verified roster Bob's sync
/// fails `RosterUnverified`; with Alice recorded only as a member it fails as not an admin; with
/// her an active admin, an activation retiring a coordinate Bob already left, and one opening
/// its successor on the retired group ID, fail too: each with nothing changed. The genuine one
/// moves his conversation to the successor generation's group, coordinate and cursor in one
/// step, erases the old group and acknowledges nothing. Retired, he reads nothing past the
/// reset: an old-generation message after it, and the activation replayed there, leave his
/// cursor at the reset.
///
/// Fail-before (web `7be78145`): `verify_control_entry` took a reset activation as cursor-only
/// (`binds_only`) under any participant device, so Bob's sync passed it without any roster,
/// kept the retired group as current and went on applying old-generation entries.
#[wasm_bindgen_test]
async fn reset_activation_retires_the_old_leaf_from_exactly_its_current_state() {
    exercise_reset_activation(false).await;
}

#[wasm_bindgen_test]
async fn reset_migration_requires_the_new_service_receipt_and_next_term() {
    exercise_reset_activation(true).await;
}

async fn exercise_reset_activation(migrating: bool) {
    let _restore = install_ds();
    let (alice, bob) = if migrating {
        (did("movealice"), did("movebob"))
    } else {
        (did("resetalice"), did("resetbob"))
    };
    let cid = "00000000-0000-4000-8000-0000000c001a";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    alice_client
        .update_group_metadata(cid.into(), "before the reset".into(), String::new())
        .await
        .unwrap();
    bob_client.sync().await.unwrap();
    let before = conversation_row(&bob_client, cid);
    drop((alice_client, bob_client));
    let prior = stored_coords(&bob, cid).expect("Bob recorded the rename");
    let generation = prior["generation"].as_i64().unwrap();
    let alice_signer = device_signer(&account_db(&alice));
    let alice_key = alice_signer.public().to_vec();
    let successor_group = [0x5a_u8; 32];
    let activation = |prior: &Value, successor_group: &[u8]| {
        let mut retired = prior.clone();
        retired["stateVersion"] = json!(prior["stateVersion"].as_i64().unwrap() + 1);
        retired["lifecycle"] = json!("superseded");
        let bytes = |byte: u8| json!({ "$bytes": STANDARD.encode([byte; 32]) });
        let successor = json!({
            "conversationId": cid, "generation": generation + 1, "stateVersion": 0,
            "groupId": { "$bytes": STANDARD.encode(successor_group) }, "epoch": 0,
            "groupContextHash": bytes(0x61), "confirmationTag": bytes(0x62),
            "lifecycle": "active",
        });
        let transition = uuid::Uuid::new_v4().to_string();
        let (ciphertext, group_info) = ([0x63_u8; 48], [0x64_u8; 64]);
        let body = json!({
            "$type": "blue.catbird.chat.defs#resetActivationBody",
            "signatureDomain": "CATBIRD-CHAT-RESET-ACTIVATE\0",
            "resetRequestId": uuid::Uuid::new_v4().to_string(), "transitionId": transition,
            "idempotencyKey": transition, "actorDid": alice, "actorDeviceId": ALICE_DEVICE,
            "conversationKind": "group", "authGeneration": 1,
            "prior": prior, "retired": retired, "successor": successor,
            "manifest": {
                "participants": [
                    { "userDid": alice, "role": "admin", "status": "active" },
                    { "userDid": bob, "role": "member", "status": "active" },
                ],
                "actorLeaf": { "userDid": alice, "deviceId": ALICE_DEVICE, "leafOrigin": "genesis" },
            },
            "genesisGroupInfo": {
                "framing": "mlsMessage", "contentType": "groupInfo",
                "bytes": { "$bytes": STANDARD.encode(group_info) },
                "sha256": STANDARD.encode(Sha256::digest(group_info)),
            },
            "metadataSnapshot": {
                "authorProof": {
                    "authGenerationAtOrigin": 1, "authorDeviceId": ALICE_DEVICE,
                    "authorDid": alice, "authorKeyId": derive_key_id(&alice_key),
                    "deviceStatusAtOrigin": "active", "originSeq": 1,
                    "originTransitionId": transition, "roleAtOrigin": "admin",
                    "signaturePublicKey": { "$bytes": STANDARD.encode(&alice_key) },
                },
                "ciphertext": { "$bytes": STANDARD.encode(ciphertext) },
                "ciphertextSha256": STANDARD.encode(Sha256::digest(ciphertext)),
                "ciphertextSize": ciphertext.len(),
                "coordinate": {
                    "conversationId": STANDARD.encode(uuid::Uuid::parse_str(cid).unwrap().as_bytes()),
                    "generation": generation + 1, "epoch": 0,
                    "groupId": { "$bytes": STANDARD.encode(successor_group) },
                    "groupContextHash": bytes(0x61), "confirmationTag": bytes(0x62),
                },
                "metadataVersion": 2, "nonce": { "$bytes": STANDARD.encode([0x65_u8; 12]) },
                "originTransitionId": transition,
            },
            "signedAt": "2026-11-07T00:00:00.000Z",
        });
        with_current_receipt(json!({
            "$type": "blue.catbird.chat.defs#resetActivationEntry", "seq": 3,
            "entryId": transition, "conversationId": cid,
            "receivedAt": "2026-11-07T00:00:00.000Z",
            "signedRequest": signed(CanonicalOperation::ActivateReset, body, &alice_signer),
        }))
    };
    // Bob's verified roster, as a creation, verified reset or roster attestation records it.
    let record_roster = |alice_role: &str| {
        let mut roster = json!({});
        roster[alice.as_str()] = json!({ "role": alice_role, "status": "active" });
        roster[bob.as_str()] = json!({ "role": "member", "status": "active" });
        account_db(&bob)
            .write_tx(|tx| {
                tx.put_account_meta(
                    &chat_wire::conversation_roster_key(cid),
                    &roster.to_string(),
                    0,
                )
            })
            .unwrap();
    };
    let members = |client: &WasmMlsClient| {
        serde_wasm_bindgen::from_value::<Vec<Value>>(client.list_members(cid.into()).unwrap())
            .unwrap()
            .len()
    };

    let genuine = activation(&prior, &successor_group);
    let migrate = |mut entry: Value, term: i64, issuer: &str| {
        let mut body = entry["signedRequest"]["body"].take();
        body["newSequencerDid"] = json!(CROSS_HOME_DS);
        body["newSequencerTerm"] = json!(term);
        entry["signedRequest"] = signed(CanonicalOperation::ActivateReset, body, &alice_signer);
        entry["sequencerReceipt"] = serde_json::from_str(&receipt_for(
            json!({
                "body": entry["signedRequest"]["body"], "seq": entry["seq"],
                "entryId": entry["entryId"], "control": true, "keyGeneration": 1,
                "sequencerDid": issuer,
            })
            .to_string(),
        ))
        .unwrap();
        entry
    };
    let mut left = prior.clone();
    left["stateVersion"] = json!(prior["stateVersion"].as_i64().unwrap() - 1);
    let retired_group = chat_wire::json_bytes(&prior["groupId"]).unwrap();
    assert_eq!(appendEntry(cid, &genuine.to_string()), 3);
    for (case, roster, entry, reason) in [
        (
            "no verified roster",
            None,
            genuine.clone(),
            format!("no verified roster for conversation {cid}"),
        ),
        (
            "a member activator",
            Some("member"),
            genuine.clone(),
            format!("{alice} is not an active admin"),
        ),
        (
            "a prior Bob already left",
            Some("admin"),
            activation(&left, &successor_group),
            "prior is not this device's current coordinate".to_owned(),
        ),
        (
            "a successor on the retired group",
            Some("admin"),
            activation(&prior, &retired_group),
            "successor is not a fresh group".to_owned(),
        ),
    ] {
        if let Some(role) = roster {
            record_roster(role);
        }
        setEntry(cid, &entry.to_string());
        let bob_client = open(&bob, BOB_DEVICE).await;
        let error = catbird_mls_web::wasm_error::js_error_diagnostic(
            &bob_client.sync().await.expect_err(case),
        );
        assert!(error.contains(&reason), "{case}: {error}");
        assert_eq!(
            (conversation_row(&bob_client, cid), members(&bob_client)),
            (before.clone(), 2),
            "{case}"
        );
        drop(bob_client);
        assert_eq!(stored_coords(&bob, cid), Some(prior.clone()), "{case}");
    }

    let genuine = if migrating {
        for entry in [
            migrate(genuine.clone(), 1, SEQUENCER),
            migrate(genuine.clone(), 2, CROSS_HOME_DS),
        ] {
            setEntry(cid, &entry.to_string());
            let client = open(&bob, BOB_DEVICE).await;
            assert!(client.sync().await.is_err());
            assert_eq!(conversation_row(&client, cid), before);
            assert_eq!(members(&client), 2);
        }
        migrate(genuine, 1, CROSS_HOME_DS)
    } else {
        genuine
    };
    setEntry(cid, &genuine.to_string());
    let bob_client = open(&bob, BOB_DEVICE).await;
    bob_client
        .sync()
        .await
        .expect("the genuine activation retires Bob's leaf");
    let retired = conversation_row(&bob_client, cid);
    assert_eq!(
        (
            retired.generation,
            retired.group_id.as_slice(),
            retired.epoch,
            retired.last_seq
        ),
        (generation + 1, successor_group.as_slice(), 0, 3)
    );
    if migrating {
        assert_eq!(retired.sequencer_did, CROSS_HOME_DS);
        assert_eq!(
            retired.space_uri,
            Some(format!(
                "at:space/{CROSS_HOME_DS}/blue.catbird.partridge.conversation/{cid}-{}",
                generation + 1
            ))
        );
        drop(bob_client);
        assert_eq!(
            account_db(&bob)
                .backend()
                .get_account_meta(&catbird_mls::client::sequencer_term_key(cid))
                .unwrap()
                .as_deref(),
            Some("1")
        );
        return;
    }
    assert_eq!(members(&bob_client), 0, "the old group is erased");
    assert!(send(&bob_client, cid, 9, "retired").await.is_err());
    assert_eq!(
        ackedUpTo(cid, BOB_DEVICE),
        2,
        "nothing acknowledged past the reset"
    );
    bob_client
        .sync()
        .await
        .expect("nothing past the reset is read");
    drop(bob_client);
    let successor = canonical(&genuine["signedRequest"]["body"]["successor"], cid);
    assert_eq!(stored_coords(&bob, cid), Some(successor));

    // Alice's old-generation message is sequenced after the reset (seq 4).
    let alice_client = open(&alice, ALICE_DEVICE).await;
    let _ = send(&alice_client, cid, 1, "old generation").await;
    drop(alice_client);
    let old_generation = entry_at(cid, 4);
    assert_eq!(
        old_generation["$type"],
        "blue.catbird.chat.defs#applicationEntry"
    );
    let mut replayed = genuine;
    replayed["seq"] = json!(4);
    let bob_client = open(&bob, BOB_DEVICE).await;
    for (case, entry) in [
        ("an old-generation message", old_generation),
        ("the activation replayed", replayed),
    ] {
        setEntry(cid, &entry.to_string());
        bob_client
            .sync()
            .await
            .unwrap_or_else(|error| panic!("{case} is never read: {error:?}"));
        assert_eq!(conversation_row(&bob_client, cid).last_seq, 3, "{case}");
    }
}

/// Leaf-recovery fulfillment adds only the requester of a pending invitation this device
/// verified: the add request of a participant acceptance whose invitation verified, for exactly
/// that device, key, auth generation and KeyPackage, at exactly the coordinate the acceptance
/// bound it to, and only once. mls-ds lists Alice a request for Carol, whom nobody invited yet,
/// with one of her own enrolled KeyPackages at the current coordinate, in Alice's inbox and in
/// the conversation state alike: Alice commits nothing and nothing moves. Alice then invites
/// Carol and Carol accepts; mls-ds lists her request with Bob's KeyPackage, Bob's key, another
/// auth generation and Bob's device: each fails that conversation's sync with no Commit sent
/// and Alice's MLS state unchanged. The genuine request adds Carol once; listed again at the
/// new coordinate, it adds nothing.
///
/// Fail-before (web `7be78145`): `fulfill_leaf_recovery_inbox` fulfilled every request
/// `getLeafRecoveryInbox` listed whose KeyPackage was the requesting account's own, so a
/// delivery service could get anyone with a registered device added.
#[wasm_bindgen_test]
async fn leaf_recovery_fulfills_only_a_verified_pending_acceptance() {
    let _restore = install_ds();
    let (alice, bob, carol) = (did("recoveralice"), did("recoverbob"), did("recovercarol"));
    let cid = "00000000-0000-4000-8000-0000000c001b";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(bob_client);
    enroll(&carol, CAROL_DEVICE).await;
    let key_id = |account: &str| derive_key_id(device_signer(&account_db(account)).public());
    let package =
        |device: &str| -> Value { serde_json::from_str(&takeKeyPackage(device)).unwrap() };
    let (bob_key_id, bob_package) = (key_id(&bob), package(BOB_DEVICE));
    let (carol_key_id, carol_package) = (key_id(&carol), package(CAROL_DEVICE));
    let fulfillments = || {
        serde_json::from_str::<Vec<String>>(&dsTransitions())
            .unwrap()
            .iter()
            .filter(|text| text.contains("leafRecoveryFulfillmentBody"))
            .count()
    };
    let local = |client: &WasmMlsClient| {
        let row = conversation_row(client, cid);
        (fulfillments(), row.epoch, row.last_seq)
    };

    // A request for a device nobody invited is no work: nothing is sent or moves.
    let current = group_coords(&bob, cid);
    let injected_id = uuid::Uuid::new_v4().to_string();
    let injected = json!([{
        "$type": "blue.catbird.chat.defs#leafRecoveryView",
        "conversationId": cid, "recoveryRequestId": injected_id,
        "requesterDid": carol, "requesterDeviceId": CAROL_DEVICE,
        "recoveryKind": "add", "boundCoordinate": current, "status": "open",
        "requestedAt": "2026-11-07T00:00:00.000Z", "expiresAt": "2099-01-01T00:00:00.000Z",
        "reservation": {
            "conversationId": cid, "recoveryRequestId": injected_id, "boundCoordinate": current,
            "requesterDid": carol, "requesterDeviceId": CAROL_DEVICE,
            "requesterKeyId": carol_key_id, "requesterAuthGeneration": 1,
            "keyPackageRef": carol_package["keyPackageRef"],
            "cipherSuite": catbird_mls_web::CIPHERSUITE_NAME,
            "purpose": "leafRecovery", "status": "active",
            "expiresAt": "2099-01-01T00:00:00.000Z", "keyPackage": carol_package,
        },
    }])
    .to_string();
    serveInbox(ALICE_DEVICE, &injected);
    serveRecoveries(cid, &injected);
    let before = local(&alice_client);
    alice_client
        .sync()
        .await
        .expect("a request this device cannot authorize is no error");
    assert_eq!(local(&alice_client), before, "nobody invited Carol");
    serveInbox(ALICE_DEVICE, "[]");
    serveRecoveries(cid, "[]");

    // Alice invites Carol and Carol accepts; mls-ds lists her request with any field the
    // acceptance did not authorize.
    accept_invitation(&alice_client, &carol, CAROL_DEVICE, cid).await;
    let genuine = serde_json::from_str::<Vec<Value>>(&recoveriesJson(cid))
        .unwrap()
        .pop()
        .expect("Carol's request");
    assert_eq!(genuine["requesterDid"], carol);
    let forged = |edit: &dyn Fn(&mut Value)| {
        let mut request = genuine.clone();
        edit(&mut request);
        json!([request]).to_string()
    };
    let variants = [
        (
            "another device's KeyPackage",
            forged(&|request| {
                request["reservation"]["keyPackage"] = bob_package.clone();
                request["reservation"]["keyPackageRef"] = bob_package["keyPackageRef"].clone();
            }),
            "not the authorized device's own",
        ),
        (
            "another key",
            forged(&|request| request["reservation"]["requesterKeyId"] = json!(bob_key_id)),
            "not the authorized request",
        ),
        (
            "another auth generation",
            forged(&|request| request["reservation"]["requesterAuthGeneration"] = json!(2)),
            "not the authorized request",
        ),
        (
            "another device",
            forged(&|request| {
                request["requesterDeviceId"] = json!(BOB_DEVICE);
                request["reservation"]["requesterDeviceId"] = json!(BOB_DEVICE);
            }),
            "not the authorized request",
        ),
    ];
    for (case, requests, reason) in variants {
        serveRecoveries(cid, &requests);
        let error = catbird_mls_web::wasm_error::js_error_diagnostic(
            &alice_client.sync().await.expect_err(case),
        );
        assert!(
            error.contains(&format!("conversation {cid}: ")) && error.contains(reason),
            "{case}: {error}"
        );
        // The acceptance itself applied once; nothing else moved.
        assert_eq!(local(&alice_client), (before.0, before.1, 3), "{case}");
    }

    serveRecoveries(cid, &json!([genuine]).to_string());
    alice_client.sync().await.expect("the authorized add");
    assert_eq!(local(&alice_client), (before.0 + 1, before.1 + 1, 4));
    // Listed again at the new coordinate, the consumed request adds nothing.
    let current = entry_at(cid, 4)["signedRequest"]["body"]["next"].clone();
    let mut again = genuine;
    again["boundCoordinate"] = current.clone();
    again["reservation"]["boundCoordinate"] = current;
    serveRecoveries(cid, &json!([again]).to_string());
    alice_client
        .sync()
        .await
        .expect("a consumed request is no work");
    assert_eq!(local(&alice_client), (before.0 + 1, before.1 + 1, 4));
}

fn serve_own_pending_inventory(account: &str, device: &str, cid: &str, inventory_sequencer: &str) {
    let coordinates = stored_coords(account, cid).unwrap();
    let state = json!({
        "conversationKind": "group",
        "sequencerDid": inventory_sequencer,
        "coordinates": coordinates,
        "participants": [{
            "userDid": account,
            "status": "pending",
            "invitationProvenance": {
                "invitationTransitionId": message_id(0xacc),
                "invitedByDid": account,
                "invitedByDeviceId": device,
            },
        }],
    });
    serveInventory(device, &json!([{ "state": state }]).to_string());
}

fn web_own_acceptance_state(account: &str, cid: &str) -> (i64, Value, Option<String>, String) {
    let db = account_db(account);
    let backend = db.backend();
    let row = backend.get_conversation(cid).unwrap().unwrap();
    let coordinates = backend
        .get_account_meta(&format!("conversation_coords:{cid}"))
        .unwrap()
        .map(|raw| canonical(&serde_json::from_str(&raw).unwrap(), cid))
        .unwrap();
    (
        row.last_seq,
        coordinates,
        backend
            .get_account_meta(&chat_wire::own_leaf_recovery_key(cid))
            .unwrap(),
        row.sequencer_did,
    )
}

/// Unsigned inventory cannot replace a retained sequencer pin for this device's own acceptance.
/// Another sequencer's genuine receipt changes nothing; the pinned sequencer's receipt succeeds.
///
/// Fail-before: the inventory `sequencerDid` selected the receipt authority and its recovery was
/// persisted.
#[wasm_bindgen_test]
async fn own_acceptance_prefers_the_existing_sequencer_pin() {
    let _restore = install_ds();
    let (alice, bob) = (did("pinalice"), did("pinbob"));
    let cid = "00000000-0000-4000-8000-0000000c0020";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(alice_client);
    drop(bob_client);
    serve_own_pending_inventory(&bob, BOB_DEVICE, cid, CROSS_HOME_DS);
    nextAcceptanceSequencer(CROSS_HOME_DS);
    let before = web_own_acceptance_state(&bob, cid);
    let bob_client = open(&bob, BOB_DEVICE).await;
    bob_client
        .sync()
        .await
        .expect_err("another sequencer's otherwise genuine receipt");
    drop(bob_client);
    assert_eq!(web_own_acceptance_state(&bob, cid), before);
    assert_eq!(before.3, SEQUENCER);

    let (alice, bob) = (did("pingoodalice"), did("pingoodbob"));
    let cid = "00000000-0000-4000-8000-0000000c0021";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(alice_client);
    drop(bob_client);
    serve_own_pending_inventory(&bob, BOB_DEVICE, cid, CROSS_HOME_DS);
    let bob_client = open(&bob, BOB_DEVICE).await;
    bob_client
        .sync()
        .await
        .expect("the pinned sequencer's genuine receipt");
    drop(bob_client);
    let state = web_own_acceptance_state(&bob, cid);
    assert!(state.2.is_some());
    assert_eq!(state.3, SEQUENCER);
}

/// An older genuinely signed and receipted acceptance cannot authorize the fresh recovery view
/// returned for a new request. Refusal preserves recovery metadata; an exact answer succeeds.
///
/// Fail-before: the old entry and fresh view were checked independently and the view was kept.
#[wasm_bindgen_test]
async fn own_acceptance_receipt_is_bound_to_the_submitted_request() {
    let _restore = install_ds();
    let (alice, bob) = (did("boundalice"), did("boundbob"));
    let cid = "00000000-0000-4000-8000-0000000c0022";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(alice_client);
    drop(bob_client);
    serve_own_pending_inventory(&bob, BOB_DEVICE, cid, SEQUENCER);
    let bob_client = open(&bob, BOB_DEVICE).await;
    bob_client.sync().await.expect("first exact acceptance");
    drop(bob_client);
    let older = entry_at(cid, 2);
    serve_own_pending_inventory(&bob, BOB_DEVICE, cid, SEQUENCER);
    replayNextAcceptance(&older.to_string());
    let before = web_own_acceptance_state(&bob, cid).2;
    let bob_client = open(&bob, BOB_DEVICE).await;
    let error = catbird_mls_web::wasm_error::js_error_diagnostic(
        &bob_client
            .sync()
            .await
            .expect_err("an older acceptance cannot authorize the fresh recovery"),
    );
    drop(bob_client);
    assert!(error.contains("signed request"), "{error}");
    assert_eq!(web_own_acceptance_state(&bob, cid).2, before);

    let (alice, bob) = (did("boundgoodalice"), did("boundgoodbob"));
    let cid = "00000000-0000-4000-8000-0000000c0023";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(alice_client);
    drop(bob_client);
    serve_own_pending_inventory(&bob, BOB_DEVICE, cid, SEQUENCER);
    let bob_client = open(&bob, BOB_DEVICE).await;
    bob_client
        .sync()
        .await
        .expect("the exact acceptance answer");
    drop(bob_client);
    assert!(web_own_acceptance_state(&bob, cid).2.is_some());
}

#[wasm_bindgen_test]
async fn retained_sender_counter_gap_is_recorded_across_membership_commit() {
    let _restore = install_ds();
    let (alice, bob, carol) = (did("retainalice"), did("retainbob"), did("retaincarol"));
    let cid = "00000000-0000-4000-8000-0000000c0097";
    let members = [
        (alice.as_str(), ALICE_DEVICE),
        (bob.as_str(), BOB_DEVICE),
        (carol.as_str(), CAROL_DEVICE),
    ];
    let mut clients = group(&members, cid).await.into_iter();
    let (alice_client, bob_client) = (clients.next().unwrap(), clients.next().unwrap());
    drop((alice_client, bob_client, clients));
    seed_roster_for_accounts(&[&alice, &bob], cid, &[&alice, &bob], &[&carol]);
    let (alice_client, bob_client) = (
        open(&alice, ALICE_DEVICE).await,
        open(&bob, BOB_DEVICE).await,
    );
    send(&bob_client, cid, 1, "before membership change")
        .await
        .unwrap();
    alice_client.sync().await.unwrap();
    bob_client
        .remove_group_member(true, cid.into(), carol)
        .await
        .unwrap();
    alice_client.sync().await.unwrap();
    drop(bob_client);
    account_db(&bob)
        .write_tx(|tx| tx.put_account_meta(&chat_wire::send_counter_key(cid), "3", 0))
        .unwrap();
    let bob_client = open(&bob, BOB_DEVICE).await;
    send(&bob_client, cid, 2, "after membership change")
        .await
        .unwrap();
    alice_client.sync().await.unwrap();
    let end = conversation_row(&alice_client, cid).last_seq;
    drop(alice_client);
    let stored = account_db(&alice)
        .backend()
        .get_account_meta(&send_counter_gap_key(cid, end))
        .unwrap()
        .unwrap();
    let evidence: catbird_mls::client::send_counter::SendCounterEvidence =
        serde_json::from_str(&stored).unwrap();
    assert_eq!(
        (evidence.expected, evidence.received, evidence.same_epoch),
        (Some(2), 4, false)
    );
}
/// Removing a member on web must mirror native `catbird-mls` and `mls-ds` (`commit_leave_ops.rs:44`):
/// Step 1 emits a generic `#commitTransitionBody` whose `manifest.participantChanges` is empty and
/// `manifest.leafChanges` drops the target's leaves; Step 2 emits a separate `#policyTransitionBody`
/// carrying `#removeParticipant` once `leafCount == 0`. If Step 1's HTTP answer is lost, the
/// subsequent `sync()` recovers Step 1 from the own-Commit journal and completes Step 2.
#[wasm_bindgen_test]
async fn removing_a_member_uses_two_step_commit_then_policy_and_recovers_after_lost_commit() {
    let _restore = install_ds();
    let (alice, bob, carol) = (did("twostepalice"), did("twostepbob"), did("twostepcarol"));
    let cid = "00000000-0000-4000-8000-0000000c0098";
    let members = [
        (alice.as_str(), ALICE_DEVICE),
        (bob.as_str(), BOB_DEVICE),
        (carol.as_str(), CAROL_DEVICE),
    ];
    let mut clients = group(&members, cid).await.into_iter();
    let (alice_client, bob_client) = (clients.next().unwrap(), clients.next().unwrap());
    drop(clients);

    let initial_roster = json!({
        alice.as_str(): { "role": "admin", "status": "active" },
        bob.as_str(): { "role": "member", "status": "active" },
        carol.as_str(): { "role": "member", "status": "active" },
    });
    drop(alice_client);
    drop(bob_client);
    for who in [&alice, &bob] {
        account_db(who)
            .write_tx(|tx| {
                tx.put_account_meta(
                    &chat_wire::conversation_roster_key(cid),
                    &initial_roster.to_string(),
                    0,
                )
            })
            .unwrap();
    }
    let init_coords = stored_coords(&alice, cid).unwrap();
    serveCoords(cid, &init_coords.to_string());
    serveParticipants(
        cid,
        &json!([
            { "userDid": alice, "role": "admin", "status": "active", "leafCount": 1 },
            { "userDid": bob, "role": "member", "status": "active", "leafCount": 1 },
            { "userDid": carol, "role": "member", "status": "active", "leafCount": 1 },
        ])
        .to_string(),
    );

    let alice_client = open(&alice, ALICE_DEVICE).await;
    let bob_client = open(&bob, BOB_DEVICE).await;

    // Nominal two-step removal of Carol.
    alice_client
        .remove_group_member(true, cid.into(), carol.clone())
        .await
        .expect("two-step removal must satisfy mls-ds generic commit rule");

    let commit_entry = entry_at(cid, 2);
    let policy_entry = entry_at(cid, 3);
    assert_eq!(commit_entry["$type"], "blue.catbird.chat.defs#commitEntry");
    assert_eq!(
        commit_entry["signedRequest"]["body"]["manifest"]["participantChanges"],
        json!([]),
        "generic commitTransitionBody must carry zero participantChanges"
    );
    assert_eq!(
        commit_entry["signedRequest"]["body"]["manifest"]["leafChanges"],
        json!([{
            "$type": "blue.catbird.chat.defs#removeLeaf",
            "userDid": carol,
            "deviceId": CAROL_DEVICE,
        }])
    );
    assert_eq!(policy_entry["$type"], "blue.catbird.chat.defs#policyEntry");
    assert_eq!(
        policy_entry["signedRequest"]["body"]["participantChanges"],
        json!([{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": carol,
        }])
    );
    assert_eq!(
        policy_entry["signedRequest"]["body"]["prior"],
        commit_entry["signedRequest"]["body"]["next"]
    );
    assert_eq!(
        policy_entry["signedRequest"]["body"]["next"]["stateVersion"],
        json!(2)
    );
    assert_eq!(
        policy_entry["signedRequest"]["body"]["next"]["epoch"],
        json!(2)
    );

    let alice_row = conversation_row(&alice_client, cid);
    assert_eq!((alice_row.epoch, alice_row.last_seq), (2, 3));

    // Bob syncs both entries and drops Carol from his verified roster.
    bob_client.sync().await.unwrap();
    let bob_row = conversation_row(&bob_client, cid);
    assert_eq!((bob_row.epoch, bob_row.last_seq), (2, 3));
    drop(bob_client);
    let bob_roster: Value = serde_json::from_str(
        &account_db(&bob)
            .backend()
            .get_account_meta(&chat_wire::conversation_roster_key(cid))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        bob_roster.get(&carol).is_none(),
        "Bob dropped Carol: {bob_roster}"
    );

    // Lost Step-1 Commit answer when removing Bob: sync recovers Step 1 and completes Step 2.
    loseNextTransition();
    alice_client
        .remove_group_member(true, cid.into(), bob.clone())
        .await
        .expect_err("lost Step-1 answer surfaces an error");
    assert_eq!(
        entry_at(cid, 4)["$type"],
        "blue.catbird.chat.defs#commitEntry"
    );
    assert_eq!(
        entry_at(cid, 4)["signedRequest"]["body"]["manifest"]["participantChanges"],
        json!([])
    );

    alice_client.sync().await.unwrap();
    let bob_policy = entry_at(cid, 5);
    assert_eq!(bob_policy["$type"], "blue.catbird.chat.defs#policyEntry");
    assert_eq!(
        bob_policy["signedRequest"]["body"]["participantChanges"],
        json!([{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": bob,
        }])
    );
    let alice_after = conversation_row(&alice_client, cid);
    assert_eq!((alice_after.epoch, alice_after.last_seq), (3, 5));
    drop(alice_client);
    let alice_roster: Value = serde_json::from_str(
        &account_db(&alice)
            .backend()
            .get_account_meta(&chat_wire::conversation_roster_key(cid))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        alice_roster.get(&bob).is_none(),
        "Alice dropped Bob: {alice_roster}"
    );
}

/// Removing a zero-leaf pending invitee has no MLS leaves to drop and must skip Step 1, emitting
/// only a `#policyTransitionBody` carrying `#removeParticipant`.
#[wasm_bindgen_test]
async fn removing_a_zero_leaf_pending_invitee_uses_policy_transition_only() {
    let _restore = install_ds();
    let (alice, bob, dave) = (
        did("zeroleafalice"),
        did("zeroleafbob"),
        did("zeroleafdave"),
    );
    let cid = "00000000-0000-4000-8000-0000000c0099";
    let (alice_client, _bob_client) = conversation(&alice, &bob, cid).await;
    drop(alice_client);
    let initial_roster = json!({
        alice.as_str(): { "role": "admin", "status": "active" },
        bob.as_str(): { "role": "member", "status": "active" },
        dave.as_str(): { "role": "member", "status": "pending" },
    });
    account_db(&alice)
        .write_tx(|tx| {
            tx.put_account_meta(
                &chat_wire::conversation_roster_key(cid),
                &initial_roster.to_string(),
                0,
            )
        })
        .unwrap();
    let init_coords = stored_coords(&alice, cid).unwrap();
    serveCoords(cid, &init_coords.to_string());
    serveParticipants(
        cid,
        &json!([
            { "userDid": alice, "role": "admin", "status": "active", "leafCount": 1 },
            { "userDid": bob, "role": "member", "status": "active", "leafCount": 1 },
            { "userDid": dave, "role": "member", "status": "pending", "leafCount": 0 },
        ])
        .to_string(),
    );

    let alice_client = open(&alice, ALICE_DEVICE).await;
    alice_client
        .remove_group_member(true, cid.into(), dave.clone())
        .await
        .expect("removing zero-leaf pending invitee must succeed via policy transition");

    let entry = entry_at(cid, 2);
    assert_eq!(entry["$type"], "blue.catbird.chat.defs#policyEntry");
    assert_eq!(
        entry["signedRequest"]["body"]["participantChanges"],
        json!([{
            "$type": "blue.catbird.chat.defs#removeParticipant",
            "userDid": dave,
        }])
    );
    let row = conversation_row(&alice_client, cid);
    assert_eq!((row.epoch, row.last_seq), (1, 2));
}

/// `list_members` must report roles from the verified stored roster rather than tagging the local
/// user as `"admin"` regardless of their real role.
#[wasm_bindgen_test]
async fn list_members_reports_verified_roster_roles_not_self_as_admin() {
    let _restore = install_ds();
    let (alice, bob) = (did("rolealice"), did("rolebob"));
    let cid = "00000000-0000-4000-8000-0000000c009a";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    drop(alice_client);
    drop(bob_client);

    let verified_roster = json!({
        alice.as_str(): { "role": "admin", "status": "active" },
        bob.as_str(): { "role": "member", "status": "active" },
    });
    for who in [&alice, &bob] {
        account_db(who)
            .write_tx(|tx| {
                tx.put_account_meta(
                    &chat_wire::conversation_roster_key(cid),
                    &verified_roster.to_string(),
                    0,
                )
            })
            .unwrap();
    }

    let alice_client = open(&alice, ALICE_DEVICE).await;
    let bob_client = open(&bob, BOB_DEVICE).await;

    let role_of = |client: &WasmMlsClient, target: &str| -> String {
        let rows: Vec<Value> =
            serde_wasm_bindgen::from_value(client.list_members(cid.into()).unwrap()).unwrap();
        rows.into_iter()
            .find(|r| r["did"].as_str() == Some(target))
            .expect("member present")["role"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    assert_eq!(role_of(&alice_client, &alice), "admin");
    assert_eq!(role_of(&alice_client, &bob), "member");
    assert_eq!(
        role_of(&bob_client, &alice),
        "admin",
        "non-admin must see real admin as admin"
    );
    assert_eq!(
        role_of(&bob_client, &bob),
        "member",
        "non-admin must not see self as admin"
    );
}

/// `acf_5ce94929`: `remove_group_member` derives admin authority strictly from `stored_roster`
/// (ignoring a spoofed `is_admin: true` argument), and `apply_synced_commit` rejects a peer
/// `CommitTransition` removing another member when the actor is recorded only as `"member"` in
/// the recipient's verified roster.
#[wasm_bindgen_test]
async fn remove_group_member_ignores_spoofed_is_admin_and_rejects_non_admin_peer_commit() {
    let _restore = install_ds();
    let (alice, bob, carol) = (did("spoofadmina"), did("spoofadminb"), did("spoofadminc"));
    let cid = "00000000-0000-4000-8000-0000000c009b";
    let members = [
        (alice.as_str(), ALICE_DEVICE),
        (bob.as_str(), BOB_DEVICE),
        (carol.as_str(), CAROL_DEVICE),
    ];
    let clients = group(&members, cid).await;
    drop(clients);

    // 1. Without a verified roster, `remove_group_member(true, ...)` fails `RosterUnverified`.
    let bob_client = open(&bob, BOB_DEVICE).await;
    let unverified_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &bob_client
            .remove_group_member(true, cid.into(), carol.clone())
            .await
            .unwrap_err(),
    );
    assert!(
        unverified_err.contains("no verified roster"),
        "expected RosterUnverified, got: {unverified_err}"
    );
    drop(bob_client);

    // 2. With Bob recorded only as `"member"`, `remove_group_member(true, ...)` STILL fails!
    seed_roster_for_accounts(&[&alice, &bob], cid, &[&alice], &[&bob, &carol]);
    let bob_client = open(&bob, BOB_DEVICE).await;
    let perm_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &bob_client
            .remove_group_member(true, cid.into(), carol.clone())
            .await
            .unwrap_err(),
    );
    assert!(
        perm_err.contains("lacks admin/moderator permission"),
        "expected InsufficientPermissions, got: {perm_err}"
    );
    drop(bob_client);

    // 3. Even if Bob locally tampering with his own DB sends a signed removal Commit to a rogue DS,
    //    Alice (whose verified roster records Bob as `"member"`) rejects Bob's peer Commit!
    seed_roster_for_accounts(&[&bob], cid, &[&alice, &bob], &[&carol]);
    let bob_client = open(&bob, BOB_DEVICE).await;
    bob_client
        .remove_group_member(true, cid.into(), carol.clone())
        .await
        .unwrap();
    drop(bob_client);

    let alice_client = open(&alice, ALICE_DEVICE).await;
    let sync_err_val = alice_client.sync().await.unwrap_err();
    let sync_err = catbird_mls_web::wasm_error::js_error_diagnostic(&sync_err_val);
    assert!(
        sync_err.contains("not an active admin"),
        "Alice must reject non-admin peer removal Commit, got: {sync_err}"
    );
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 1);
}

/// Force `apply_fetched_entries` to bypass the batched application fast path and execute the
/// single-entry fallback path. Storing a coordinate with `epoch = 2` and no `generation`,
/// `groupContextHash`, or `confirmationTag` makes `parsed_local_coords` `None` (so
/// `coords_unparseable` skips `app_batch`) while `verify_application_prior_or_flag_fork` accepts
/// epoch-1 entries (`prior_epoch < local_epoch`) and the MLS group stays at epoch 1.
fn force_single_entry_application_path(account: &str, cid: &str) {
    let db = account_db(account);
    db.write_tx(|tx| {
        tx.put_account_meta(
            &format!("conversation_coords:{cid}"),
            &json!({ "epoch": 2 }).to_string(),
            0,
        )
    })
    .unwrap();
}

/// Craft a valid MLS application entry from Bob whose `originalSenderAttestation` signs a
/// mismatched `senderDeviceId` while still passing outer signature, decryption, AAD equality,
/// and `extract_plaintext_body_and_verify_aad`.
fn craft_mismatched_attestation_entry(
    bob: &str,
    cid: &str,
    template_entry: &Value,
    msg_n: u32,
) -> Value {
    use catbird_mls::canonical_transport::canonical_application_aad_bytes;
    use catbird_mls::messaging::receive::{
        OriginalSenderArchiveAttestationEnvelope, PrivateMessageAadEnvelope,
        PrivateMessagePlaintextEnvelope,
    };
    use catbird_mls::storage::{OpenMlsKvProvider, OpenMlsKvStorage};
    use openmls_traits::signatures::Signer as _;
    use openmls_traits::OpenMlsProvider as _;

    let bob_db = account_db(bob);
    let bob_signer = device_signer(&bob_db);
    let msg_id = message_id(msg_n);
    let convo_uuid = uuid::Uuid::parse_str(cid).unwrap();
    let msg_uuid = uuid::Uuid::parse_str(&msg_id).unwrap();

    let payload = MLSMessagePayload::text("spoofed attestation");
    let frame_json = serde_json::to_string(&payload).unwrap();
    let frame_nonce = [0x42u8; 32];
    let archive_commitment =
        PrivateMessageAadEnvelope::for_payload(&frame_nonce, frame_json.as_bytes())
            .archive_commitment;
    let sender_pk: [u8; 32] = bob_signer.public().try_into().unwrap();
    let wrong_device_id = "00000000-0000-4000-8000-000000000bad";
    let attestation_transcript =
        labyrinth_protocol::transcripts::original_sender_archive_transcript_v2(
            bob,
            wrong_device_id,
            &sender_pk,
            cid,
            &msg_id,
            &archive_commitment,
        );
    let mismatched_attestation = OriginalSenderArchiveAttestationEnvelope {
        sender_did: bob.to_string(),
        sender_device_id: wrong_device_id.to_string(),
        sender_transport_public_key: bob_signer.public().to_vec(),
        signature: bob_signer.sign(&attestation_transcript).unwrap(),
    };
    let inner_plaintext = PrivateMessagePlaintextEnvelope {
        frame_nonce,
        canonical_payload_bytes: frame_json.as_bytes().to_vec(),
        original_sender_attestation: Some(mismatched_attestation.clone()),
    }
    .to_padded_bytes()
    .unwrap();

    let mut aad_val = template_entry["signedRequest"]["body"]["aad"].clone();
    aad_val["messageId"] = json!(STANDARD.encode(msg_uuid.as_bytes()));
    aad_val["conversationId"] = json!(STANDARD.encode(convo_uuid.as_bytes()));
    aad_val["archiveCommitment"] = json!({ "$bytes": STANDARD.encode(archive_commitment) });
    aad_val["originalSenderAttestation"] = mismatched_attestation.to_aad_json();
    let aad_bytes = canonical_application_aad_bytes(&aad_val).unwrap();

    let ciphertext = bob_db
        .write_tx(|tx| {
            let convo = tx.get_conversation(cid)?.unwrap();
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let mut group =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .unwrap()
                    .unwrap();
            group.set_aad(aad_bytes.clone());
            let mls_out = group
                .create_message(&provider, &bob_signer, &inner_plaintext)
                .unwrap();
            group.set_aad(Vec::new());
            Ok(mls_out.tls_serialize_detached().unwrap())
        })
        .unwrap();

    resigned(
        template_entry,
        CanonicalOperation::SendMessage,
        &bob_signer,
        |body| {
            body["messageId"] = json!(msg_id);
            body["aad"] = aad_val;
            body["applicationMessage"]["bytes"] = json!({ "$bytes": STANDARD.encode(&ciphertext) });
        },
    )
}

#[wasm_bindgen_test]
async fn batched_and_single_entry_paths_reject_invalid_aad_receipt_and_attestation_identically() {
    #[derive(Clone, Copy)]
    enum TamperCase {
        InvalidAad,
        InvalidReceipt,
        MismatchedAttestation,
    }

    let cases = [
        (
            TamperCase::InvalidAad,
            "decrypted MLS AAD differs from signed outer application AAD",
        ),
        (TamperCase::InvalidReceipt, "I13"),
        (
            TamperCase::MismatchedAttestation,
            "original sender attestation differs from decrypted MLS sender leaf",
        ),
    ];

    for (case_idx, (case, expected_err)) in cases.into_iter().enumerate() {
        let case_tag = ["aad", "rcpt", "att"][case_idx];
        for (mode_idx, single_entry) in [false, true].into_iter().enumerate() {
            let mode_tag = if single_entry { "s" } else { "b" };
            let _restore = install_ds();
            let (alice, bob) = (
                did(&format!("veralice{case_tag}{mode_tag}")),
                did(&format!("verbob{case_tag}{mode_tag}")),
            );
            let cid = format!("00000000-0000-4000-8000-0000000d0{case_idx:01}{mode_idx:01}1");
            let (alice_client, bob_client) = conversation(&alice, &bob, &cid).await;
            send(&bob_client, &cid, 1, "good prefix").await.unwrap();
            send(&bob_client, &cid, 2, "target message").await.unwrap();
            drop(bob_client);

            match case {
                TamperCase::InvalidAad => {
                    let bob_signer = device_signer(&account_db(&bob));
                    let tampered = resigned(
                        &entry_at(&cid, 3),
                        CanonicalOperation::SendMessage,
                        &bob_signer,
                        |body| {
                            body["aad"]["archiveCommitment"] =
                                json!({ "$bytes": STANDARD.encode([0x55u8; 32]) });
                        },
                    );
                    setEntry(&cid, &tampered.to_string());
                }
                TamperCase::InvalidReceipt => {
                    tamperReceipt(&cid, 3);
                }
                TamperCase::MismatchedAttestation => {
                    let template = entry_at(&cid, 3);
                    let mut tampered = craft_mismatched_attestation_entry(&bob, &cid, &template, 2);
                    tampered["entryId"] = json!(message_id(2));
                    setEntry(&cid, &tampered.to_string());
                }
            }

            drop(alice_client);
            if single_entry {
                force_single_entry_application_path(&alice, &cid);
            }
            let alice_client = open(&alice, ALICE_DEVICE).await;
            let err_val = alice_client
                .sync()
                .await
                .expect_err("tampered entry must fail");
            let err = catbird_mls_web::wasm_error::js_error_diagnostic(&err_val);
            assert!(
                err.contains(expected_err),
                "single_entry={single_entry}: expected error containing {expected_err:?}, got: {err}"
            );
            assert_eq!(
                timeline(&alice_client, &cid),
                timeline_of(&[(2, "good prefix")]),
                "single_entry={single_entry}: valid prefix committed, tampered entry rolled back"
            );
            assert_eq!(
                conversation_row(&alice_client, &cid).last_seq,
                2,
                "single_entry={single_entry}: cursor stopped below tampered entry"
            );
        }
    }
}

#[wasm_bindgen_test]
async fn single_entry_path_tombstones_undecryptable_current_epoch_entry() {
    let _restore = install_ds();
    let (alice, bob) = (did("singlegapalice"), did("singlegapbob"));
    let cid = "00000000-0000-4000-8000-0000000d0901";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;
    enforceSendOrder(false);
    holdNextSend();
    send(&bob_client, cid, 1, "late").await.unwrap_err();
    for n in 2..=11 {
        send(&bob_client, cid, n, &format!("newer {n}"))
            .await
            .unwrap();
    }
    deliverHeld();
    drop(bob_client);
    let bob_signer = device_signer(&account_db(&bob));
    let late = resigned(
        &entry_at(cid, 12),
        CanonicalOperation::SendMessage,
        &bob_signer,
        |body| body["sendCounter"] = json!(11),
    );
    setEntry(cid, &late.to_string());
    drop(alice_client);
    force_single_entry_application_path(&alice, cid);
    let alice_client = open(&alice, ALICE_DEVICE).await;

    // `apply_fetched_entries` succeeds on the single-entry path and tombstones seq 12; only
    // the post-pass ACK step sees our synthetic `{"epoch": 2}` coordinate.
    let sync_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .sync()
            .await
            .expect_err("synthetic single-entry coordinate fails only at post-pass ACK"),
    );
    assert!(
        sync_err.contains("coordinate missing groupContextHash"),
        "expected only post-pass ACK coordinate error, got: {sync_err}"
    );
    let mut expected: Vec<(i64, String)> = (2..=11).map(|n| (n, format!("newer {n}"))).collect();
    expected.push((12, chat_wire::UNDECRYPTABLE_MESSAGE_NOTICE.into()));
    assert_eq!(timeline(&alice_client, cid), expected);
    assert_eq!(conversation_row(&alice_client, cid).last_seq, 12);
    drop(alice_client);
    let evidence = account_db(&alice)
        .backend()
        .get_labyrinth_state(&chat_wire::undecryptable_evidence_key(cid, &message_id(1)))
        .unwrap()
        .expect("undecryptable evidence");
    let evidence: chat_wire::UndecryptableEntryEvidence =
        serde_json::from_slice(&evidence).unwrap();
    assert_eq!(
        (
            evidence.seq,
            evidence.epoch,
            evidence.reason.as_str(),
            evidence.sender_did.as_str(),
            evidence.sender_device_id.as_str(),
        ),
        (12, 1, "TooDistantInThePast", bob.as_str(), BOB_DEVICE)
    );
}

#[wasm_bindgen_test]
async fn local_offline_reaction_round_trip() {
    let _restore = install_ds();
    let (alice, bob) = (did("reactalice"), did("reactbob"));
    let cid = "00000000-0000-4000-8000-0000000d0902";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;

    let target_row = send(&bob_client, cid, 1, "offline target")
        .await
        .expect("bob sends target message");
    assert_eq!(target_row.message_id, message_id(1));
    alice_client.sync().await.expect("alice syncs target");

    let assert_reaction_json = |label: &str, plaintext_json: &str, expected_action: &str| {
        let parsed: Value = serde_json::from_str(plaintext_json)
            .unwrap_or_else(|e| panic!("{label}: invalid JSON {plaintext_json:?}: {e}"));
        assert_eq!(
            parsed["messageType"], "reaction",
            "{label}: expected top-level messageType \"reaction\", got {parsed}"
        );
        assert!(
            parsed.get("text").is_none(),
            "{label}: reaction payload must not have an outer text wrapper: {parsed}"
        );
        assert_eq!(parsed["reaction"]["messageId"], message_id(1), "{label}");
        assert_eq!(parsed["reaction"]["emoji"], "🐦", "{label}");
        assert_eq!(parsed["reaction"]["action"], expected_action, "{label}");
    };

    for (msg_num, action) in [(2u32, "add"), (3u32, "remove")] {
        let reaction_id = message_id(msg_num);
        let sent_js = alice_client
            .send_reaction(
                cid.into(),
                reaction_id.clone(),
                message_id(1),
                "🐦".into(),
                action.into(),
            )
            .await
            .unwrap_or_else(|err| panic!("alice send_reaction({action}) failed: {err:?}"));
        let sent_row: MessageRow = serde_wasm_bindgen::from_value(sent_js).unwrap();
        assert_eq!(sent_row.message_id, reaction_id);
        assert_reaction_json(
            &format!("sender row ({action})"),
            &sent_row.plaintext_json,
            action,
        );

        bob_client
            .sync()
            .await
            .unwrap_or_else(|err| panic!("bob sync ({action}) failed: {err:?}"));
        let bob_rows: Vec<MessageRow> =
            serde_wasm_bindgen::from_value(bob_client.list_messages(cid.into(), None, 50).unwrap())
                .unwrap();
        let received_row = bob_rows
            .into_iter()
            .find(|row| row.message_id == reaction_id)
            .unwrap_or_else(|| panic!("bob missing received reaction {reaction_id} ({action})"));
        assert_reaction_json(
            &format!("received row ({action})"),
            &received_row.plaintext_json,
            action,
        );
    }

    // Normal text that looks like a reaction JSON frame must still round-trip as text.
    let json_looking_text = r#"{"version":1,"messageType":"reaction","reaction":{"messageId":"00000000-0000-4000-8000-000000000001","emoji":"🐦","action":"add"}}"#;
    let text_sent = send(&bob_client, cid, 4, json_looking_text)
        .await
        .expect("bob sends json-looking text");
    alice_client
        .sync()
        .await
        .expect("alice syncs json-looking text");
    let alice_rows: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(alice_client.list_messages(cid.into(), None, 50).unwrap())
            .unwrap();
    let text_received = alice_rows
        .into_iter()
        .find(|row| row.message_id == message_id(4))
        .expect("alice received json-looking text");
    for (label, raw) in [
        ("json-looking sender row", text_sent.plaintext_json.as_str()),
        (
            "json-looking received row",
            text_received.plaintext_json.as_str(),
        ),
    ] {
        let parsed: Value = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed["text"], json_looking_text, "{label}");
        assert!(parsed.get("reaction").is_none(), "{label}");
        assert_ne!(parsed["messageType"], "reaction", "{label}");
    }

    // Verify Bob's persisted archive representation for both received reactions.
    drop(alice_client);
    drop(bob_client);
    let bob_db = account_db(&bob);
    for (msg_num, action) in [(2u32, "add"), (3u32, "remove")] {
        let reaction_id = message_id(msg_num);
        let evidence_key = format!("native.message:{cid}:{reaction_id}");
        let raw = bob_db
            .backend()
            .get_labyrinth_state(&evidence_key)
            .unwrap()
            .unwrap_or_else(|| panic!("bob missing archive evidence for {reaction_id}"));
        let archive: QueuedLabyrinthArchivePayload = serde_json::from_slice(&raw).unwrap();
        assert_reaction_json(
            &format!("archive plaintext_json ({action})"),
            &archive.plaintext_json,
            action,
        );
        assert_reaction_json(
            &format!("archive labyrinth_frame_json ({action})"),
            &archive.labyrinth_frame_json,
            action,
        );
        assert_eq!(archive.plaintext_json, archive.labyrinth_frame_json);
    }
}

#[wasm_bindgen_test]
async fn promote_and_demote_member_sign_policy_transition_retry_stale_and_guard_last_admin() {
    let _restore = install_ds();
    let (alice, bob) = (did("roleflowalice"), did("roleflowbob"));
    let cid = "00000000-0000-4000-8000-0000000d0903";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;

    // Without a verified roster, role mutations must fail closed locally.
    let unverified_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .demote_member(cid.into(), alice.clone())
            .await
            .expect_err("role mutation without verified roster must fail closed"),
    );
    assert!(
        unverified_err.contains("no verified roster"),
        "expected missing-roster refusal, got: {unverified_err}"
    );
    drop(alice_client);
    drop(bob_client);

    // Seed verified roster with Alice as sole active admin and Bob as active member in both stores.
    seed_roster_for_accounts(&[&alice, &bob], cid, &[&alice], &[&bob]);
    let alice_client = open(&alice, ALICE_DEVICE).await;
    let bob_client = open(&bob, BOB_DEVICE).await;

    let role_of = |client: &WasmMlsClient, target: &str| -> String {
        let rows: Vec<Value> =
            serde_wasm_bindgen::from_value(client.list_members(cid.into()).unwrap()).unwrap();
        rows.into_iter()
            .find(|r| r["did"].as_str() == Some(target))
            .expect("member present")["role"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    // Sole active admin cannot demote self.
    let err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &alice_client
            .demote_member(cid.into(), alice.clone())
            .await
            .expect_err("sole admin demotion must fail locally"),
    );
    assert!(
        err.contains("LastAdminRequired"),
        "expected LastAdminRequired, got: {err}"
    );

    // Non-admin Bob cannot promote himself.
    let bob_err = catbird_mls_web::wasm_error::js_error_diagnostic(
        &bob_client
            .promote_member(cid.into(), bob.clone())
            .await
            .expect_err("non-admin promotion must fail locally"),
    );
    assert!(
        bob_err.contains("Forbidden"),
        "expected Forbidden, got: {bob_err}"
    );

    // Inject one StaleCoordinates conflict to verify retry on promote_member.
    failNextTransitionWithStale();
    alice_client
        .promote_member(cid.into(), bob.clone())
        .await
        .expect("promote_member should retry after StaleCoordinates and succeed");

    assert_eq!(role_of(&alice_client, &bob), "admin");
    bob_client.sync().await.unwrap();
    assert_eq!(
        role_of(&bob_client, &bob),
        "admin",
        "peer must observe promoted role after sync"
    );

    // Now Alice can demote herself since Bob is an active admin.
    alice_client
        .demote_member(cid.into(), alice.clone())
        .await
        .expect("demote_member should succeed when another active admin exists");
    assert_eq!(role_of(&alice_client, &alice), "member");
    bob_client.sync().await.unwrap();
    assert_eq!(role_of(&bob_client, &alice), "member");
    assert_eq!(role_of(&bob_client, &bob), "admin");
}

#[wasm_bindgen_test]
async fn edit_tombstone_and_local_delete_round_trip_and_persist_across_reopen() {
    let _restore = install_ds();
    let (alice, bob) = (did("mutflowalice"), did("mutflowbob"));
    let cid = "00000000-0000-4000-8000-0000000d0904";
    let (alice_client, bob_client) = conversation(&alice, &bob, cid).await;

    let target_row = send(&alice_client, cid, 1, "original secret text")
        .await
        .expect("alice sends original message");
    let target_id = message_id(1);
    let target_seq = u64::try_from(target_row.seq).expect("positive original seq");
    assert!(target_seq >= 1);
    let expected_target_b64 =
        STANDARD.encode(uuid::Uuid::parse_str(&target_id).unwrap().as_bytes());
    bob_client.sync().await.expect("bob syncs original message");

    // Unavailable / invalid target checks must fail closed before sending with structured WasmErrorPayload.
    let assert_invalid_input = |err: wasm_bindgen::JsValue, expected_diag: &str| {
        let payload: catbird_mls_web::wasm_error::WasmErrorPayload =
            serde_wasm_bindgen::from_value(err)
                .expect("mls_to_js_err must return structured WasmErrorPayload");
        assert_eq!(payload.code, "InvalidInput");
        assert_eq!(
            payload.category,
            catbird_mls_web::wasm_error::WasmErrorCategory::Validation
        );
        assert!(
            payload.diagnostic.contains(expected_diag),
            "expected diagnostic containing `{expected_diag}`, got: {}",
            payload.diagnostic
        );
    };

    let missing_err = alice_client
        .send_edit(
            cid.into(),
            message_id(90),
            message_id(99),
            "nope".into(),
            None,
        )
        .await
        .expect_err("unknown target must fail");
    assert_invalid_input(missing_err, "unavailable target");

    let zero_seq_err = alice_client
        .send_edit(
            cid.into(),
            message_id(91),
            target_id.clone(),
            "nope".into(),
            Some(0),
        )
        .await
        .expect_err("targetSeq=0 must be rejected");
    assert_invalid_input(zero_seq_err, "out of range");

    let oversized_seq_err = alice_client
        .send_tombstone(
            cid.into(),
            message_id(92),
            target_id.clone(),
            Some(9_007_199_254_740_992),
        )
        .await
        .expect_err("oversized targetSeq must be rejected");
    assert_invalid_input(oversized_seq_err, "out of range");

    let mismatched_seq_err = alice_client
        .send_edit(
            cid.into(),
            message_id(93),
            target_id.clone(),
            "nope".into(),
            Some(target_seq + 10),
        )
        .await
        .expect_err("mismatched targetSeq must be rejected");
    assert_invalid_input(mismatched_seq_err, "unavailable target");

    // Send edit with target_seq = None: WasmMlsClient resolves target_row.seq from SQLite.
    let edit_id = message_id(2);
    let edit_js = alice_client
        .send_edit(
            cid.into(),
            edit_id.clone(),
            target_id.clone(),
            "updated beacon text".into(),
            None,
        )
        .await
        .expect("alice sends edit resolving original row");
    let edit_row: MessageRow = serde_wasm_bindgen::from_value(edit_js).unwrap();
    let assert_edit_frame = |label: &str, plaintext_json: &str, expected_text: &str| {
        let parsed: Value = serde_json::from_str(plaintext_json).unwrap();
        assert_eq!(parsed["version"], 1, "{label}");
        assert_eq!(parsed["messageType"], "edit", "{label}");
        assert!(parsed.get("text").is_none(), "{label}");
        assert_eq!(
            parsed["edit"]["$type"], "blue.catbird.chat.defs#editFrameBody",
            "{label}"
        );
        assert!(parsed["edit"].get("messageId").is_none(), "{label}");
        assert_eq!(parsed["edit"]["target"]["targetSeq"], target_seq, "{label}");
        assert_eq!(
            parsed["edit"]["target"]["targetMessageId"],
            json!({ "$bytes": expected_target_b64 }),
            "{label}"
        );
        assert_eq!(parsed["edit"]["replacementText"], expected_text, "{label}");
    };
    assert_edit_frame(
        "alice edit row",
        &edit_row.plaintext_json,
        "updated beacon text",
    );

    // Targeting an edit row (mutation) must fail closed.
    assert!(
        alice_client
            .send_edit(
                cid.into(),
                message_id(94),
                edit_id.clone(),
                "nested edit".into(),
                None,
            )
            .await
            .is_err(),
        "mutation row must not be editable"
    );

    bob_client.sync().await.expect("bob syncs edit");
    let bob_rows: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(bob_client.list_messages(cid.into(), None, 50).unwrap())
            .unwrap();
    let bob_edit = bob_rows
        .iter()
        .find(|r| r.message_id == edit_id)
        .expect("bob timeline contains edit row");
    assert_edit_frame(
        "bob edit row",
        &bob_edit.plaintext_json,
        "updated beacon text",
    );

    let search_ids = |client: &WasmMlsClient, q: &str| -> Vec<String> {
        let hits: Vec<Value> =
            serde_wasm_bindgen::from_value(client.search_messages(q.into()).unwrap()).unwrap();
        hits.into_iter()
            .filter_map(|h| h["messageId"].as_str().map(str::to_owned))
            .collect()
    };
    assert_eq!(
        search_ids(&bob_client, "updated beacon"),
        vec![target_id.clone()]
    );
    assert!(search_ids(&bob_client, "original secret").is_empty());

    // Non-author tombstone from Bob must NOT dominate Alice's message.
    let spoof_tomb_id = message_id(3);
    bob_client
        .send_tombstone(
            cid.into(),
            spoof_tomb_id.clone(),
            target_id.clone(),
            Some(target_seq),
        )
        .await
        .expect("bob sends non-author tombstone");
    alice_client
        .sync()
        .await
        .expect("alice syncs non-author tombstone");
    assert_eq!(
        search_ids(&alice_client, "updated beacon"),
        vec![target_id.clone()],
        "non-author tombstone must not suppress target"
    );

    // Author tombstone from Alice permanently dominates earlier and later edits.
    let tomb_id = message_id(4);
    let tomb_js = alice_client
        .send_tombstone(
            cid.into(),
            tomb_id.clone(),
            target_id.clone(),
            Some(target_seq),
        )
        .await
        .expect("alice sends author tombstone");
    let tomb_row: MessageRow = serde_wasm_bindgen::from_value(tomb_js).unwrap();
    let tomb_parsed: Value = serde_json::from_str(&tomb_row.plaintext_json).unwrap();
    assert_eq!(tomb_parsed["messageType"], "tombstone");
    assert_eq!(
        tomb_parsed["tombstone"]["$type"],
        "blue.catbird.chat.defs#tombstoneFrameBody"
    );
    assert!(tomb_parsed["tombstone"].get("messageId").is_none());
    assert_eq!(tomb_parsed["tombstone"]["target"]["targetSeq"], target_seq);
    assert_eq!(
        tomb_parsed["tombstone"]["target"]["targetMessageId"],
        json!({ "$bytes": expected_target_b64 })
    );

    // Later edit after tombstone must not resurrect the message.
    alice_client
        .send_edit(
            cid.into(),
            message_id(5),
            target_id.clone(),
            "attempt resurrect text".into(),
            Some(target_seq),
        )
        .await
        .expect("alice sends post-tombstone edit");
    bob_client
        .sync()
        .await
        .expect("bob syncs tombstone and later edit");
    assert!(search_ids(&alice_client, "updated beacon").is_empty());
    assert!(search_ids(&alice_client, "attempt resurrect").is_empty());
    assert!(search_ids(&bob_client, "updated beacon").is_empty());
    assert!(search_ids(&bob_client, "attempt resurrect").is_empty());

    // Local delete ("Delete for me") must reject unsupported identifiers before writing any marker.
    let bad_local_del_err = alice_client
        .delete_local_message(cid.into(), "not-a-uuid".into())
        .expect_err("non-UUID messageId must be rejected by delete_local_message");
    assert_invalid_input(bad_local_del_err, "valid UUID");

    // Local delete ("Delete for me") removes the row and stays deleted across DB reopen,
    // including when called with an uppercase UUID variant (e.g. trailing uppercase `A`).
    let local_del_id = message_id(10);
    let local_del_id_upper = local_del_id.to_ascii_uppercase();
    assert!(
        local_del_id_upper.ends_with('A'),
        "message_id(10) uppercase variant must exercise trailing uppercase hex digit"
    );
    send(&bob_client, cid, 10, "local delete uppercase target")
        .await
        .expect("bob sends second message");

    let local_del_lower_id = message_id(11);
    send(&bob_client, cid, 11, "local delete canonical target")
        .await
        .expect("bob sends third message");

    alice_client
        .sync()
        .await
        .expect("alice syncs local delete target messages");
    assert_eq!(
        search_ids(&alice_client, "local delete uppercase target"),
        vec![local_del_id.clone()]
    );
    assert_eq!(
        search_ids(&alice_client, "local delete canonical target"),
        vec![local_del_lower_id.clone()]
    );

    alice_client
        .delete_local_message(cid.into(), local_del_id_upper)
        .expect("alice deletes message locally using uppercase UUID");
    alice_client
        .delete_local_message(cid.into(), local_del_lower_id.clone())
        .expect("alice deletes message locally using canonical lowercase UUID");
    let alice_after_del: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(alice_client.list_messages(cid.into(), None, 50).unwrap())
            .unwrap();
    assert!(
        !alice_after_del.iter().any(|r| r.message_id == local_del_id),
        "uppercase local delete must remove row from list_messages"
    );
    assert!(
        !alice_after_del
            .iter()
            .any(|r| r.message_id == local_del_lower_id),
        "canonical local delete must remove row from list_messages"
    );
    assert!(search_ids(&alice_client, "local delete uppercase target").is_empty());
    assert!(search_ids(&alice_client, "local delete canonical target").is_empty());

    // Close and reopen Alice's OPFS SQLite database to confirm durability.
    drop(alice_client);
    drop(bob_client);
    let alice_reopened = open(&alice, ALICE_DEVICE).await;
    let alice_reopened_rows: Vec<MessageRow> =
        serde_wasm_bindgen::from_value(alice_reopened.list_messages(cid.into(), None, 50).unwrap())
            .unwrap();
    assert!(
        !alice_reopened_rows
            .iter()
            .any(|r| r.message_id == local_del_id),
        "uppercase-deleted message must stay absent after reopen"
    );
    assert!(
        !alice_reopened_rows
            .iter()
            .any(|r| r.message_id == local_del_lower_id),
        "locally deleted message must stay absent after reopen"
    );
    assert!(
        search_ids(&alice_reopened, "local delete uppercase target").is_empty(),
        "uppercase-deleted message must stay absent from search after reopen"
    );
    assert!(
        search_ids(&alice_reopened, "local delete canonical target").is_empty(),
        "locally deleted message must stay absent from search after reopen"
    );
    drop(alice_reopened);

    let db = account_db(&alice);
    assert_eq!(
        db.backend()
            .get_account_meta(&format!("local_deleted_message:{cid}:not-a-uuid"))
            .unwrap(),
        None,
        "rejected local delete must not write an account_meta marker"
    );
    let marker_key = format!("local_deleted_message:{cid}:{local_del_id}");
    assert_eq!(
        db.backend()
            .get_account_meta(&marker_key)
            .unwrap()
            .as_deref(),
        Some("1"),
        "uppercase local delete must persist canonical lowercase marker in account_meta"
    );
    let lower_marker_key = format!("local_deleted_message:{cid}:{local_del_lower_id}");
    assert_eq!(
        db.backend()
            .get_account_meta(&lower_marker_key)
            .unwrap()
            .as_deref(),
        Some("1"),
        "canonical local delete marker must persist in account_meta"
    );
}

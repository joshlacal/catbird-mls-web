//! An invite rotation can succeed on the delivery service while writing the
//! new invitation to the channel's Space fails. Exercise that boundary across
//! a real worker database close and reopen, with a local fetch fixture.
#![cfg(target_arch = "wasm32")]
#![forbid(unsafe_code)]

mod common;

use catbird_mls::client::channel_scaling::channel_invite_auto_rotate_key;
use catbird_mls::client::invite_link::{
    derive_invite_link_keys, local_invite_link_secret_key, verified_invite_links_key,
    AdminInviteLinkSecretRecord, InviteLinkMode, VerifiedActiveInviteLink, VerifiedInviteLinkTable,
};
use catbird_mls::metadata::{ChannelHistoryPolicy, ChannelPostPolicy, WorkspaceBinding};
use catbird_mls::storage::{driver_wasm::WasmSqlBackend as _, ConversationRow};
use catbird_mls::workspaces::channel_workspace_binding_meta_key;
use catbird_mls_web::{channels_space_uri_js, security_policy::conversation_kind_key, SqliteConn};
use common::client::{account_db, enroll_at_home, open_client_at_home};
use common::fetch::RestoreFetch;
use common::pds::pds_repo_op_closure;
use common::receipt::{jwk_did_doc_for, receipt_for_closure};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const GROUP: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const RKEY: &str = "3m2a4b5c6d7e8";
const OWNER: &str = "did:plc:zyxwvutsrqponmlkjihgfedc";
const DEVICE: &str = "00000000-0000-4000-8000-000000000001";
const CID: &str = "11111111-2222-4333-8444-555555555555";
const OLD: &str = "00000000-0000-4000-8000-000000000002";
const NEW: &str = "00000000-0000-4000-8000-000000000003";
const OLD_SECRET: [u8; 32] = [6; 32];
const DS: &str = "did:web:chat.example.com";

#[wasm_bindgen(inline_js = r#"
let publication;
export function installPublicationFixture(group, space, rkey, record, owner) {
    const collection = "blue.catbird.chat.channel";
    const cid = "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
    const state = publication = {reads: 0, grants: 0, attempts: [], value: JSON.parse(record)};
    globalThis.fetch = async (input, init) => {
        const request = new Request(input, init);
        const url = new URL(request.url);
        const name = url.pathname.slice("/xrpc/".length);
        const reply = (obj, status) => globalThis.__catbirdTestFetch.jsonReply(request.url, obj, status);
        const invalid = () => reply({error: "InvalidFixtureRequest", message: name}, 400);
        if (name === "com.atproto.server.getServiceAuth") {
            const lxm = url.searchParams.get("lxm");
            if (!["org.atgrp.internal.listSpaceRecords", "org.atgrp.internal.getGroupAuth", "org.atgrp.internal.getGroup", "org.atgrp.internal.listMembers"].includes(lxm)) return invalid();
            return reply({token: "fixture.workspace.service"});
        }
        if (name === "org.atgrp.internal.listMembers") {
            if (url.searchParams.get("group") !== group) return invalid();
            return reply({members: [{actor: {did: owner}, roles: [{role: state.role || "admin"}]}]});
        }
        if (name === "org.atgrp.internal.getGroup") {
            return reply({group: {did: group, handle: "group.example.com"},
                spaces: [{uri: space, spaceType: "blue.catbird.chat.channels",
                    policy: {$type: "org.atgrp.policy", grants: [{role:"admin", read:true}, {role:"member",read:true}]}}]});
        }
        if (name === "org.atgrp.internal.listSpaceRecords") {
            const q = url.searchParams;
            if (q.get("group") === group && q.get("collection") === "org.atgrp.role") return reply({records: []});
            if (q.get("group") !== group || q.get("space") !== space || q.get("collection") !== collection) return invalid();
            state.reads++;
            const entry = {
                uri: "at://" + group + "/" + collection + "/" + rkey, repo: group, cid,
                value: state.value, createdAt: "2026-12-28T00:00:00.000Z"
            };
            return reply({records: state.duplicate ? [entry, entry] : [entry]});
        }
        if (name === "org.atgrp.internal.getGroupAuth") {
            const body = await request.json();
            if (body.group !== group || body.space !== space || !request.headers.has("dpop")) return invalid();
            state.grants++;
            if (state.edit === "delegate") {
                state.value.joinAccess = {
                    $type: "blue.catbird.chat.channel#delegationAccess", approvalRequired: true
                };
            } else if (state.edit === "duplicate") {
                state.duplicate = true;
            } else if (state.grants === 2) {
                // Simulate an edit by another client while this request is in flight.
                state.value.order = 28;
                state.value.newerClientField = {label: "keep this", flags: [true, false]};
            }
            return reply({did: group, accessJwt: "fixture.group.write", pds: url.origin,
                collections: [{collection}], expiresAt: "2030-01-01T00:00:00Z"});
        }
        if (name === "com.atproto.space.putRecord") {
            const body = await request.json();
            if (body.repo !== group || body.space !== space || body.collection !== collection ||
                body.rkey !== rkey || !request.headers.has("dpop")) return invalid();
            state.attempts.push(body.record.joinAccess?.inviteLinkId);
            if (state.attempts.length === 1) {
                state.value.topic = "Changed before retry";
                return reply({error: "ServiceUnavailable", message: "injected putRecord failure"}, 503);
            }
            state.value = body.record;
            return reply({uri: space + "/" + collection + "/" + rkey, cid});
        }
        return invalid();
    };
}
// Complete the signed creation receipt and return the *submitted* encrypted
// preview to a second browser client. No preview or new secret is precomputed.
export function installRotationService(receipt, digest, repoOp, didDoc, sequencer, seq) {
    const workspace = globalThis.fetch, state = publication, records = {};
    const {jsonReply, handlePlcDidDoc, handlePdsRepoOp} = globalThis.__catbirdTestFetch;
    state.creations = 0;
    state.redemptions = 0;
    let preview, token = 0;
    globalThis.fetch = async (input, init) => {
        const request = new Request(input, init);
        const url = new URL(request.url);
        const name = url.pathname.replace(/^\/xrpc\//, "");
        const reply = (obj, status) => jsonReply(request.url, obj, status);
        if (url.hostname === "plc.directory")
            return handlePlcDidDoc(request, url, repoOp, "https://pds.catbird.test");
        if (url.pathname === "/.well-known/did.json") return reply(JSON.parse(didDoc));
        const text = request.method === "POST" ? await request.clone().text() : "";
        const repoReply = handlePdsRepoOp(name, request, url, text, records, repoOp);
        if (repoReply) return repoReply;
        if (name === "com.atproto.server.getServiceAuth" &&
                url.searchParams.get("lxm")?.startsWith("blue.catbird."))
            return reply({token:"fixture.ds."+(++token)});
        if (!name.startsWith("blue.catbird.chat.")) return workspace(request);
        const req = text ? JSON.parse(text) : {};
        const body = req.signedRequest?.body;
        switch (name) {
            case "blue.catbird.chat.enrollDevice":
                return reply({device:{deviceId:body.deviceId, keyId:body.keyId,
                    signaturePublicKey:body.signaturePublicKey, authGeneration:1,
                    status:"active", availablePackageCount:2, reservedPackageCount:0,
                    createdAt:"2026-11-07T00:00:00.000Z", updatedAt:"2026-11-07T00:00:00.000Z"}});
            case "blue.catbird.chat.publishDirectRequestKeys":
                return reply({revision:body.revision, enabled:true});
            case "blue.catbird.chat.replenishKeyPackages":
                return reply({acceptedCount:body.keyPackages.length});
            case "blue.catbird.chat.revokeInviteLink": {
                const sequencerReceipt = JSON.parse(receipt(JSON.stringify({
                    body,seq,control:true,sequencerDid:sequencer
                })));
                const entry = {$type:"blue.catbird.chat.defs#inviteLinkRevokedEntry",
                    entryId:body.transitionId, conversationId:body.conversationId, seq,
                    signedRequest:req.signedRequest,
                    receivedAt:new Date(sequencerReceipt.issuedAtMs).toISOString(),
                    sequencerReceipt};
                state.revoked = body.inviteLinkId;
                return reply({entry,coordinates:body.next});
            }
            case "blue.catbird.chat.createInviteLink": {
                state.creations++;
                if (body.replaceInviteLinkId !== state.value.joinAccess.inviteLinkId ||
                    body.mode !== "approvalRequired" || body.maxUses !== 12)
                    return reply({error:"InvalidReplacement"},400);
                const sequencerReceipt = JSON.parse(receipt(JSON.stringify({
                    body,seq,control:true,sequencerDid:sequencer
                })));
                const now = new Date(sequencerReceipt.issuedAtMs).toISOString();
                const entry = {$type:"blue.catbird.chat.defs#inviteLinkCreatedEntry",
                    entryId:body.transitionId, conversationId:body.conversationId, seq,
                    signedRequest:req.signedRequest, receivedAt:now, sequencerReceipt};
                const inviteLink = {inviteLinkId:body.inviteLinkId, conversationId:body.conversationId,
                    generation:body.next.generation, createdSeq:seq, createdByDid:body.actorDid,
                    createdByDeviceId:body.actorDeviceId, inviteKeyId:body.inviteKeyId,
                    mode:body.mode, maxUses:body.maxUses, useCount:0, status:"active",createdAt:now};
                state.issued = body.inviteLinkId;
                preview = {active:true, mode:body.mode, encryptedPreview:req.encryptedPreview,
                    previewNonce:body.previewNonce, memberCount:1, restrictedByAllowlist:false};
                return reply({entry,coordinates:body.next,inviteLink});
            }
            case "blue.catbird.chat.getInviteLinkPreview":
                return reply(url.searchParams.get("inviteLinkId") === state.issued ? preview : {active:false});
            case "blue.catbird.chat.redeemInviteLink": {
                if (body.inviteLinkId !== state.issued) return reply({error:"InactiveInvite"},400);
                state.redemptions++;
                return reply({outcome:"joinRequested",joinRequest:{
                    joinRequestId:"33333333-4444-4555-8666-777777777777",
                    conversationId:body.conversationId,inviteLinkId:body.inviteLinkId,
                    requesterDid:body.actorDid,requesterDeviceId:body.actorDeviceId,
                    keyPackageRef:body.keyPackageRef, recoveryRequestId:body.recoveryRequestId,
                    redemptionDigest:{$bytes:digest(JSON.stringify(body))},
                    status:"pending",requestedAt:new Date().toISOString(),
                    expiresAt:new Date(Date.now()+86400000).toISOString()}});
            }
            default: return reply({error:"NotFound",message:name},404);
        }
    };
}
export function publicationRole(role) { publication.role = role; }
export function editDuringGrant(edit) { publication.edit = edit; }
export function publicationFixtureState() {
    return JSON.stringify(publication);
}
"#)]
extern "C" {
    fn installPublicationFixture(group: &str, space: &str, rkey: &str, record: &str, owner: &str);
    fn installRotationService(
        receipt: &js_sys::Function,
        digest: &js_sys::Function,
        repo_op: &js_sys::Function,
        did_doc: &str,
        sequencer: &str,
        seq: u32,
    );
    fn publicationRole(role: &str);
    fn editDuringGrant(edit: &str);
    fn publicationFixtureState() -> String;
}

fn mutation_digest() -> Closure<dyn Fn(String) -> String> {
    Closure::<dyn Fn(String) -> String>::new(|body: String| {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let body = serde_json::from_str(&body).unwrap();
        STANDARD.encode(common::receipt::control_mutation_digest(&body))
    })
}

fn pending() -> Option<String> {
    account_db(OWNER)
        .backend()
        .get_account_meta(&channel_invite_auto_rotate_key(CID))
        .unwrap()
}

enum PublicationState {
    BeforeRotation(usize),
    WaitingForSpace,
}

fn seed_channel(space: &str, owner: &str, state: PublicationState) {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let (id, denials, secret_bytes) = match state {
        PublicationState::BeforeRotation(n) => (OLD, n, OLD_SECRET),
        PublicationState::WaitingForSpace => (NEW, 0, [7; 32]),
    };
    let binding = WorkspaceBinding {
        group_did: GROUP.into(),
        channel_space_uri: space.into(),
        channel_rkey: RKEY.into(),
        channel_mode: "mls".into(),
        history_policy: ChannelHistoryPolicy::FromJoin,
        post_policy: ChannelPostPolicy::AllMembers,
        predecessor_conversation_id: None,
        history_rolling_days: None,
    };
    let mut links = VerifiedInviteLinkTable::default();
    links.active.insert(
        id.into(),
        VerifiedActiveInviteLink {
            invite_link_id: id.into(),
            invite_public_key: derive_invite_link_keys(&secret_bytes).public_key,
            mode: InviteLinkMode::ApprovalRequired,
            allowed_dids: None,
            max_uses: Some(12),
            use_count: 0,
            expires_at: None,
            created_seq: 3,
            denied_did_hashes_after_created_seq: vec![],
        },
    );
    let active = links.active.get_mut(id).unwrap();
    for i in 0..denials {
        active
            .record_removal(&format!("did:web:removed-{i}.example.com"), 4 + i as u64)
            .unwrap();
    }
    let secret = AdminInviteLinkSecretRecord::new(
        id.into(),
        CID.into(),
        DS.into(),
        &secret_bytes,
        "2026-12-31T00:00:00.000Z".into(),
    )
    .unwrap();
    account_db(owner)
        .write_tx(|tx| {
            tx.upsert_conversation(&ConversationRow {
                conversation_id: CID.to_owned(),
                group_id: vec![1; 32],
                generation: 1,
                epoch: 0,
                last_seq: 3 + denials as i64,
                sequencer_did: DS.to_owned(),
                space_uri: None,
                title: None,
                unread_count: 0,
                updated_at_ms: 0,
            })?;
            tx.put_account_meta(
                &format!("conversation_coords:{CID}"),
                &json!({
                    "conversationId":CID,"groupId":{"$bytes":STANDARD.encode([1;32])},
                    "groupContextHash":{"$bytes":STANDARD.encode([2;32])},
                    "confirmationTag":{"$bytes":STANDARD.encode([3;32])},
                    "generation":1,"epoch":0,"stateVersion":4,"lifecycle":"active"
                })
                .to_string(),
                0,
            )?;
            tx.put_account_meta(&conversation_kind_key(CID), "channel", 0)?;
            tx.put_account_meta(
                &catbird_mls::client::chat_wire::conversation_roster_key(CID),
                &json!({(owner):{"role":"admin","status":"active"}}).to_string(),
                0,
            )?;
            tx.put_account_meta(
                &channel_workspace_binding_meta_key(CID),
                &serde_json::to_string(&binding)?,
                0,
            )?;
            tx.put_account_meta(
                &verified_invite_links_key(CID),
                &serde_json::to_string(&links)?,
                0,
            )?;
            tx.put_account_meta(
                &local_invite_link_secret_key(id),
                &serde_json::to_string(&secret)?,
                0,
            )?;
            if matches!(state, PublicationState::BeforeRotation(_)) {
                return tx.delete_account_meta(&channel_invite_auto_rotate_key(CID));
            }
            tx.put_account_meta(
                &channel_invite_auto_rotate_key(CID),
                &json!({"previous": OLD, "replacement": NEW}).to_string(),
                0,
            )
        })
        .unwrap();
}

fn install_channel(space: &str, owner: &str) {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let record = json!({
        "$type": "blue.catbird.chat.channel", "channelMode": "mls", "conversationId": CID,
        "sequencerDid": DS, "name": "General", "order": 12, "postPolicy": "allMembers",
        "historyVisibility": {"$type": "blue.catbird.chat.channel#historyFromJoin"},
        "joinAccess": {"$type": "blue.catbird.chat.channel#inviteLinkAccess",
            "inviteLinkId": OLD, "inviteSecret": URL_SAFE_NO_PAD.encode(OLD_SECRET), "mode": "approvalRequired"},
        "createdAt": "2026-12-31T00:00:00.000Z"
    });
    installPublicationFixture(GROUP, space, RKEY, &record.to_string(), owner);
}

#[wasm_bindgen_test]
async fn retry_channel_publication_after_reopen_without_another_rotation() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let _guard = RestoreFetch::capture();
    let space = channels_space_uri_js(GROUP.into(), "default".into());
    install_channel(&space, OWNER);
    let state = || serde_json::from_str::<Value>(&publicationFixtureState()).unwrap();
    SqliteConn::initialize_opfs().await.unwrap();
    seed_channel(&space, OWNER, PublicationState::WaitingForSpace);
    let journal = pending().unwrap();
    {
        let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
        client
            .cache_workspace_host_hint(
                GROUP.into(),
                "https://groups.example.com".into(),
                "did:web:groups.example.com".into(),
            )
            .unwrap();
        assert!(client
            .auto_rotate_channel_invite_links_if_needed(CID.into())
            .await
            .is_err());
        assert_eq!(state()["attempts"], json!([NEW]));
        assert_eq!(state()["value"]["joinAccess"]["inviteLinkId"], OLD);
        client.close();
    }
    assert_eq!(pending().unwrap(), journal);
    {
        let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
        for _ in 0..2 {
            let rotated = client
                .auto_rotate_channel_invite_links_if_needed(CID.into())
                .await
                .unwrap();
            assert!(js_sys::Array::is_array(&rotated));
            assert_eq!(js_sys::Array::from(&rotated).length(), 0);
        }
        client.close();
    }
    assert!(pending().is_none());
    let result = state();
    assert_eq!(result["reads"], 4);
    assert_eq!(result["grants"], 2);
    assert_eq!(result["attempts"], json!([NEW, NEW]));
    assert_eq!(result["value"]["topic"], "Changed before retry");
    assert_eq!(result["value"]["order"], 28);
    assert_eq!(
        result["value"]["newerClientField"],
        json!({"label":"keep this","flags":[true,false]})
    );
    assert_eq!(result["value"]["joinAccess"]["inviteLinkId"], NEW);
    assert_eq!(result["value"]["joinAccess"]["mode"], "approvalRequired");
    assert!(result["value"]["joinAccess"]["inviteSecret"] == URL_SAFE_NO_PAD.encode([7; 32]));
}

#[wasm_bindgen_test]
async fn revoking_an_unpublished_replacement_retires_the_retry_across_reopen() {
    use wasm_bindgen::JsCast as _;
    let _guard = RestoreFetch::capture();
    let admin = common::client::did("revoke");
    let space = channels_space_uri_js(GROUP.into(), "default".into());
    install_channel(&space, &admin);
    let receipt = receipt_for_closure();
    let digest = mutation_digest();
    let repo = pds_repo_op_closure();
    installRotationService(
        receipt.as_ref().unchecked_ref(),
        digest.as_ref().unchecked_ref(),
        repo.as_ref().unchecked_ref(),
        &jwk_did_doc_for(DS, 1..=1).to_string(),
        DS,
        4,
    );
    let state = || serde_json::from_str::<Value>(&publicationFixtureState()).unwrap();
    SqliteConn::initialize_opfs().await.unwrap();
    enroll_at_home(&admin, DEVICE, DS).await;
    seed_channel(&space, &admin, PublicationState::WaitingForSpace);
    let mut client = open_client_at_home(&admin, DEVICE, DS).await;
    client
        .cache_workspace_host_hint(
            GROUP.into(),
            "https://groups.example.com".into(),
            "did:web:groups.example.com".into(),
        )
        .unwrap();
    client
        .auto_rotate_channel_invite_links_if_needed(CID.into())
        .await
        .expect_err("injected first write failure");
    assert_eq!(state()["attempts"], json!([NEW]));
    client
        .revoke_invite_link(CID.into(), NEW.into())
        .await
        .unwrap();
    client.close();
    assert_eq!(state()["revoked"], NEW);
    assert!(account_db(&admin)
        .backend()
        .get_account_meta(&local_invite_link_secret_key(NEW))
        .unwrap()
        .is_none());
    let mut reopened = open_client_at_home(&admin, DEVICE, DS).await;
    let links = reopened
        .auto_rotate_channel_invite_links_if_needed(CID.into())
        .await
        .unwrap();
    assert_eq!(js_sys::Array::from(&links).length(), 0);
    assert_eq!(state()["creations"], 0);
    assert_eq!(state()["attempts"], json!([NEW]));
    assert_eq!(state()["grants"], 1);
    reopened.close();
    assert!(account_db(&admin)
        .backend()
        .get_account_meta(&channel_invite_auto_rotate_key(CID))
        .unwrap()
        .is_none());
}

#[wasm_bindgen_test]
async fn recheck_space_after_grant_preserves_delegation_and_defers_ambiguous_writes() {
    let _guard = RestoreFetch::capture();
    let space = channels_space_uri_js(GROUP.into(), "default".into());
    let state = || serde_json::from_str::<Value>(&publicationFixtureState()).unwrap();
    SqliteConn::initialize_opfs().await.unwrap();
    seed_channel(&space, OWNER, PublicationState::WaitingForSpace);
    let journal = pending().unwrap();
    install_channel(&space, OWNER);
    editDuringGrant("duplicate");
    let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
    client
        .cache_workspace_host_hint(
            GROUP.into(),
            "https://groups.example.com".into(),
            "did:web:groups.example.com".into(),
        )
        .unwrap();
    assert!(client
        .auto_rotate_channel_invite_links_if_needed(CID.into())
        .await
        .is_err());
    assert_eq!(state()["reads"], 2);
    assert_eq!(state()["attempts"], json!([]));
    client.close();
    assert_eq!(pending().as_deref(), Some(journal.as_str()));

    // On the next attempt a different administrator switches the channel to
    // delegated access. Preserve their decision and retire the old journal.
    install_channel(&space, OWNER);
    editDuringGrant("delegate");
    let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
    let links = client
        .auto_rotate_channel_invite_links_if_needed(CID.into())
        .await
        .unwrap();
    assert_eq!(js_sys::Array::from(&links).length(), 0);
    assert_eq!(state()["reads"], 2);
    assert_eq!(state()["attempts"], json!([]));
    assert_eq!(
        state()["value"]["joinAccess"],
        json!({"$type":"blue.catbird.chat.channel#delegationAccess","approvalRequired":true})
    );
    client.close();
    assert!(pending().is_none());
}

#[wasm_bindgen_test]
async fn workspace_reconcile_retries_only_the_pending_publication_for_a_current_admin() {
    let _guard = RestoreFetch::capture();
    let space = channels_space_uri_js(GROUP.into(), "default".into());
    install_channel(&space, OWNER);
    let state = || serde_json::from_str::<Value>(&publicationFixtureState()).unwrap();
    SqliteConn::initialize_opfs().await.unwrap();
    seed_channel(&space, OWNER, PublicationState::WaitingForSpace);
    let origin = "https://groups.example.com";
    let host = "did:web:groups.example.com";
    {
        let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
        client
            .cache_workspace_host_hint(GROUP.into(), origin.into(), host.into())
            .unwrap();
        assert!(client
            .auto_rotate_channel_invite_links_if_needed(CID.into())
            .await
            .is_err());
        assert_eq!(state()["attempts"], json!([NEW]));
        client.close();
    }
    let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
    let check = || {
        client.inspect_workspace_channel_drift(
            GROUP.into(),
            origin.into(),
            host.into(),
            space.clone(),
            RKEY.into(),
            CID.into(),
        )
    };
    let repair = || {
        client.reconcile_workspace_channel(
            GROUP.into(),
            origin.into(),
            host.into(),
            space.clone(),
            RKEY.into(),
            CID.into(),
        )
    };
    let value = |v| serde_wasm_bindgen::from_value::<Value>(v).unwrap();

    publicationRole("member");
    assert_eq!(
        value(check().await.unwrap())["inviteLinkRotationNeeded"],
        false
    );
    let skipped = value(repair().await.unwrap());
    assert_eq!(skipped["updatedChannelSpaceRecord"], false);
    assert_eq!(state()["attempts"], json!([NEW]));
    assert_eq!(state()["value"]["joinAccess"]["inviteLinkId"], OLD);

    publicationRole("admin");
    let drift = value(check().await.unwrap());
    assert_eq!(drift["membersToRemove"], json!([]));
    assert_eq!(drift["roleUpdates"], json!([]));
    assert_eq!(drift["inviteLinkRotationNeeded"], true);
    assert_eq!(state()["attempts"], json!([NEW]));
    let finished = value(repair().await.unwrap());
    assert_eq!(finished["rotatedInviteLinkId"], NEW);
    assert_eq!(finished["updatedChannelSpaceRecord"], true);
    assert_eq!(
        value(check().await.unwrap())["inviteLinkRotationNeeded"],
        false
    );
    assert_eq!(
        value(repair().await.unwrap())["updatedChannelSpaceRecord"],
        false
    );
    assert_eq!(state()["attempts"], json!([NEW, NEW]));
    assert_eq!(state()["grants"], 2);
    assert_eq!(state()["value"]["topic"], "Changed before retry");
    assert_eq!(state()["value"]["joinAccess"]["inviteLinkId"], NEW);
    client.close();
    assert!(pending().is_none());
}

#[wasm_bindgen_test]
async fn threshold_rotation_survives_failed_publication_and_a_second_client_requests_to_join() {
    use catbird_mls::client::channel_scaling::CHANNEL_INVITE_DENIAL_AUTO_ROTATE_THRESHOLD as LIMIT;
    use wasm_bindgen::JsCast as _;
    let admin = common::client::did("admin");
    let guest = common::client::did("guest");
    let other_device = "22222222-2222-4222-8222-222222222222";
    let space = channels_space_uri_js(GROUP.into(), "default".into());
    let _guard = RestoreFetch::capture();
    install_channel(&space, &admin);
    let receipt = receipt_for_closure();
    let digest = mutation_digest();
    let repo = pds_repo_op_closure();
    installRotationService(
        receipt.as_ref().unchecked_ref(),
        digest.as_ref().unchecked_ref(),
        repo.as_ref().unchecked_ref(),
        &jwk_did_doc_for(DS, 1..=1).to_string(),
        DS,
        4 + LIMIT as u32,
    );
    let state = || serde_json::from_str::<Value>(&publicationFixtureState()).unwrap();
    let origin = "https://groups.example.com";
    let host = "did:web:groups.example.com";
    SqliteConn::initialize_opfs().await.unwrap();
    enroll_at_home(&admin, DEVICE, DS).await;
    enroll_at_home(&guest, other_device, DS).await;
    // A completed removal contributes exactly one distinct denial to the link.
    // Populate the same table the sync engine hands to the rotation API.
    for denials in [LIMIT - 1, LIMIT] {
        seed_channel(&space, &admin, PublicationState::BeforeRotation(denials));
        let mut client = open_client_at_home(&admin, DEVICE, DS).await;
        client
            .cache_workspace_host_hint(GROUP.into(), origin.into(), host.into())
            .unwrap();
        let result = client
            .auto_rotate_channel_invite_links_if_needed(CID.into())
            .await;
        if denials < LIMIT {
            assert_eq!(js_sys::Array::from(&result.unwrap()).length(), 0);
            assert_eq!(state()["creations"], 0);
            assert_eq!(state()["reads"], 0);
        } else {
            result.expect_err("the first Space write must fail");
            assert_eq!(state()["creations"], 1);
            assert_eq!(state()["attempts"], json!([state()["issued"]]));
            assert_eq!(state()["value"]["joinAccess"]["inviteLinkId"], OLD);
        }
        client.close();
    }
    let issued = state()["issued"].as_str().unwrap().to_owned();
    assert_ne!(issued, OLD);
    let journal = || {
        account_db(&admin)
            .backend()
            .get_account_meta(&channel_invite_auto_rotate_key(CID))
            .unwrap()
    };
    assert_eq!(
        serde_json::from_str::<Value>(&journal().unwrap()).unwrap(),
        json!({"previous":OLD,"replacement":issued})
    );
    let mut resumed = open_client_at_home(&admin, DEVICE, DS).await;
    let repaired = resumed
        .reconcile_workspace_channel(
            GROUP.into(),
            origin.into(),
            host.into(),
            space.clone(),
            RKEY.into(),
            CID.into(),
        )
        .await
        .unwrap();
    let repaired: Value = serde_wasm_bindgen::from_value(repaired).unwrap();
    assert_eq!(repaired["updatedChannelSpaceRecord"], true);
    assert_eq!(repaired["rotatedInviteLinkId"], issued);
    resumed.close();
    assert!(journal().is_none());
    let record = state()["value"].clone();
    assert_eq!(record["topic"], "Changed before retry");
    assert_eq!(record["joinAccess"]["inviteLinkId"], issued);
    assert_eq!(state()["attempts"], json!([issued, issued]));
    // Only the published record supplies access to the guest. The guest must
    // decrypt the original encrypted preview to discover the conversation.
    let mut joining = open_client_at_home(&guest, other_device, DS).await;
    let input = json!({
        "groupDid":GROUP,"hostOrigin":origin,"hostDid":host,
        "channelSpaceUri":space,"channelRkey":RKEY,
        "conversationId":record["conversationId"],"sequencerDid":record["sequencerDid"],
        "inviteLinkId":record["joinAccess"]["inviteLinkId"],
        "inviteSecret":record["joinAccess"]["inviteSecret"]
    });
    // The public method accepts a plain JavaScript object. A default map
    // serialization of serde_json::Value would pass a JavaScript Map.
    let result = joining
        .join_channel(js_sys::JSON::parse(&input.to_string()).unwrap())
        .await
        .unwrap();
    let result: Value = serde_wasm_bindgen::from_value(result).unwrap();
    assert_eq!(result["outcome"], "joinRequested");
    assert_eq!(result["conversationId"], CID);
    assert_eq!(result["inviteLinkId"], issued);
    assert_eq!(result["joinRequest"]["requesterDid"], guest);
    assert_eq!(result["joinRequest"]["verifiedRedemption"], true);
    assert_eq!(state()["creations"], 1);
    assert_eq!(state()["redemptions"], 1);
    joining.close();
}

fn cache_host_hint(client: &catbird_mls_web::WasmMlsClient) {
    client
        .cache_workspace_host_hint(
            GROUP.into(),
            "https://groups.example.com".into(),
            "did:web:groups.example.com".into(),
        )
        .unwrap();
}

#[wasm_bindgen_test]
async fn a_demoted_or_removed_account_cannot_finish_a_publication_by_retrying() {
    let _guard = RestoreFetch::capture();
    let space = channels_space_uri_js(GROUP.into(), "default".into());
    install_channel(&space, OWNER);
    let state = || serde_json::from_str::<Value>(&publicationFixtureState()).unwrap();
    SqliteConn::initialize_opfs().await.unwrap();
    seed_channel(&space, OWNER, PublicationState::WaitingForSpace);
    let journal = pending().unwrap();
    let set_channel_roster = |roster: Value| {
        account_db(OWNER)
            .write_tx(|tx| {
                tx.put_account_meta(
                    &catbird_mls::client::chat_wire::conversation_roster_key(CID),
                    &roster.to_string(),
                    0,
                )
            })
            .unwrap();
    };
    let retry = || async {
        let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
        cache_host_hint(&client);
        let result = client
            .auto_rotate_channel_invite_links_if_needed(CID.into())
            .await;
        client.close();
        result.map(|links| js_sys::Array::from(&links).length())
    };
    // The account still manages the channel, and only the Space write fails.
    assert!(retry().await.is_err());
    assert_eq!(state()["attempts"], json!([NEW]));
    assert_eq!(state()["grants"], 1);

    let refused = |result: Result<u32, JsValue>| {
        assert!(result.is_err());
        // Refused before asking for write access, with the retry preserved.
        assert_eq!(state()["grants"], 1);
        assert_eq!(state()["attempts"], json!([NEW]));
        assert_eq!(state()["value"]["joinAccess"]["inviteLinkId"], OLD);
        assert_eq!(pending().unwrap(), journal);
    };
    // Demoted in the workspace.
    publicationRole("member");
    refused(retry().await);
    publicationRole("admin");
    // Demoted in the channel, then removed from it.
    set_channel_roster(json!({(OWNER):{"role":"member","status":"active"}}));
    refused(retry().await);
    set_channel_roster(json!({}));
    refused(retry().await);

    // The same publication completes once the account manages both again.
    set_channel_roster(json!({(OWNER):{"role":"admin","status":"active"}}));
    assert_eq!(retry().await.unwrap(), 0);
    assert_eq!(state()["attempts"], json!([NEW, NEW]));
    assert_eq!(state()["value"]["joinAccess"]["inviteLinkId"], NEW);
    assert!(pending().is_none());
}

#[wasm_bindgen_test]
async fn a_revoked_replacement_does_not_block_later_rotations() {
    let _guard = RestoreFetch::capture();
    let space = channels_space_uri_js(GROUP.into(), "default".into());
    install_channel(&space, OWNER);
    let state = || serde_json::from_str::<Value>(&publicationFixtureState()).unwrap();
    SqliteConn::initialize_opfs().await.unwrap();
    seed_channel(&space, OWNER, PublicationState::WaitingForSpace);
    let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
    cache_host_hint(&client);
    assert!(client
        .auto_rotate_channel_invite_links_if_needed(CID.into())
        .await
        .is_err());
    assert_eq!(state()["attempts"], json!([NEW]));
    client.close();

    // A verified revocation of the replacement leaves no active link behind.
    account_db(OWNER)
        .write_tx(|tx| {
            tx.put_account_meta(
                &verified_invite_links_key(CID),
                &serde_json::to_string(&VerifiedInviteLinkTable::default())?,
                0,
            )
        })
        .unwrap();
    let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
    cache_host_hint(&client);
    for _ in 0..2 {
        let rotated = client
            .auto_rotate_channel_invite_links_if_needed(CID.into())
            .await
            .unwrap();
        assert_eq!(js_sys::Array::from(&rotated).length(), 0);
    }
    client.close();
    assert!(pending().is_none());
    // The revoked link was never offered to the channel again.
    assert_eq!(state()["attempts"], json!([NEW]));
    assert_eq!(state()["grants"], 1);
    assert_eq!(state()["value"]["joinAccess"]["inviteLinkId"], OLD);
}

/// Each way of sending content to a channel waits while someone who left the workspace can read it.
#[wasm_bindgen_test]
async fn sends_to_a_channel_are_held_while_a_departed_member_can_read() {
    let _guard = RestoreFetch::capture();
    let space = channels_space_uri_js(GROUP.into(), "default".into());
    install_channel(&space, OWNER);
    publicationRole("member");
    SqliteConn::initialize_opfs().await.unwrap();
    seed_channel(&space, OWNER, PublicationState::BeforeRotation(0));
    let set_roster = |roster: Value| {
        account_db(OWNER)
            .write_tx(|tx| {
                tx.put_account_meta(
                    &catbird_mls::client::chat_wire::conversation_roster_key(CID),
                    &roster.to_string(),
                    0,
                )
            })
            .unwrap();
    };
    let member = json!({"role": "member", "status": "active"});
    let mut roster = json!({(OWNER): member.clone()});
    roster["did:plc:departedmemberaaaaaaaaaa"] = member;
    set_roster(roster);

    let code = |error: JsValue| {
        js_sys::Reflect::get(&error, &"code".into())
            .unwrap()
            .as_string()
    };
    let id = || "44444444-4444-4444-8444-444444444444".to_owned();
    let hint = |client: &catbird_mls_web::WasmMlsClient| {
        client
            .cache_workspace_host_hint(
                GROUP.into(),
                "https://groups.example.com".into(),
                "did:web:groups.example.com".into(),
            )
            .unwrap();
    };
    {
        let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
        hint(&client);
        let held = [
            client.send_message(CID.into(), id(), "hi".into()).await,
            client
                .send_reaction(CID.into(), id(), NEW.into(), "👍".into(), "add".into())
                .await,
            client
                .send_edit(CID.into(), id(), NEW.into(), "hi again".into(), None)
                .await,
            client
                .upload_conversation_attachment(CID.into(), &[1, 2, 3], "image/png".into())
                .await,
        ];
        for result in held {
            assert_eq!(
                code(result.unwrap_err()).as_deref(),
                Some("ChannelHasDepartedMember")
            );
        }
        client.close();
    }

    set_roster(json!({(OWNER): {"role": "member", "status": "active"}}));
    let mut client = open_client_at_home(OWNER, DEVICE, DS).await;
    hint(&client);
    let before = serde_json::from_str::<Value>(&publicationFixtureState()).unwrap()["reads"]
        .as_u64()
        .unwrap();
    for _ in 0..2 {
        // This fixture has no encrypted group, so the send fails later, past the member check.
        let error = client
            .send_message(CID.into(), id(), "hi".into())
            .await
            .unwrap_err();
        assert!(!code(error).is_some_and(|code| code.starts_with("Channel")));
    }
    let after = serde_json::from_str::<Value>(&publicationFixtureState()).unwrap()["reads"]
        .as_u64()
        .unwrap();
    assert_eq!(after - before, 1, "a clean check is reused");
    client.close();
}

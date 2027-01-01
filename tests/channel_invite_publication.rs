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
use common::client::{account_db, open_client_at_home};
use common::fetch::RestoreFetch;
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
            return reply({records: [{
                uri: "at://" + group + "/" + collection + "/" + rkey, repo: group, cid,
                value: state.value, createdAt: "2026-12-28T00:00:00.000Z"
            }]});
        }
        if (name === "org.atgrp.internal.getGroupAuth") {
            const body = await request.json();
            if (body.group !== group || body.space !== space || !request.headers.has("dpop")) return invalid();
            state.grants++;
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
export function publicationRole(role) { publication.role = role; }
export function publicationFixtureState() {
    return JSON.stringify(publication);
}
"#)]
extern "C" {
    fn installPublicationFixture(group: &str, space: &str, rkey: &str, record: &str, owner: &str);
    fn publicationRole(role: &str);
    fn publicationFixtureState() -> String;
}

fn pending() -> Option<String> {
    account_db(OWNER)
        .backend()
        .get_account_meta(&channel_invite_auto_rotate_key(CID))
        .unwrap()
}

fn seed_verified_replacement(space: &str) {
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
        NEW.into(),
        VerifiedActiveInviteLink {
            invite_link_id: NEW.into(),
            invite_public_key: derive_invite_link_keys(&[7; 32]).public_key,
            mode: InviteLinkMode::ApprovalRequired,
            allowed_dids: None,
            max_uses: Some(12),
            use_count: 0,
            expires_at: None,
            created_seq: 3,
            denied_did_hashes_after_created_seq: vec![],
        },
    );
    let secret = AdminInviteLinkSecretRecord::new(
        NEW.into(),
        CID.into(),
        DS.into(),
        &[7; 32],
        "2026-12-31T00:00:00.000Z".into(),
    )
    .unwrap();
    account_db(OWNER)
        .write_tx(|tx| {
            tx.upsert_conversation(&ConversationRow {
                conversation_id: CID.to_owned(),
                group_id: vec![1, 2, 3],
                generation: 0,
                epoch: 0,
                last_seq: 3,
                sequencer_did: DS.to_owned(),
                space_uri: None,
                title: None,
                unread_count: 0,
                updated_at_ms: 0,
            })?;
            tx.put_account_meta(&conversation_kind_key(CID), "channel", 0)?;
            tx.put_account_meta(
                &catbird_mls::client::chat_wire::conversation_roster_key(CID),
                &json!({(OWNER):{"role":"admin","status":"active"}}).to_string(),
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
                &local_invite_link_secret_key(NEW),
                &serde_json::to_string(&secret)?,
                0,
            )?;
            tx.put_account_meta(
                &channel_invite_auto_rotate_key(CID),
                &json!({"previous": OLD, "replacement": NEW}).to_string(),
                0,
            )
        })
        .unwrap();
}

#[wasm_bindgen_test]
async fn retry_channel_publication_after_reopen_without_another_rotation() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let _guard = RestoreFetch::capture();
    let space = channels_space_uri_js(GROUP.into(), "default".into());
    let record = json!({
        "$type": "blue.catbird.chat.channel", "channelMode": "mls", "conversationId": CID,
        "sequencerDid": DS, "name": "General", "order": 12, "postPolicy": "allMembers",
        "historyVisibility": {"$type": "blue.catbird.chat.channel#historyFromJoin"},
        "joinAccess": {"$type": "blue.catbird.chat.channel#inviteLinkAccess",
            "inviteLinkId": OLD, "inviteSecret": "old", "mode": "approvalRequired"},
        "createdAt": "2026-12-31T00:00:00.000Z"
    });
    installPublicationFixture(GROUP, &space, RKEY, &record.to_string(), OWNER);
    let state = || serde_json::from_str::<Value>(&publicationFixtureState()).unwrap();
    SqliteConn::initialize_opfs().await.unwrap();
    seed_verified_replacement(&space);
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
    assert_eq!(result["reads"], 2);
    assert_eq!(result["grants"], 2);
    assert_eq!(result["attempts"], json!([NEW, NEW]));
    assert_eq!(result["value"]["topic"], "Changed before retry");
    assert_eq!(result["value"]["joinAccess"]["inviteLinkId"], NEW);
    assert_eq!(result["value"]["joinAccess"]["mode"], "approvalRequired");
    assert!(result["value"]["joinAccess"]["inviteSecret"] == URL_SAFE_NO_PAD.encode([7; 32]));
}

#[wasm_bindgen_test]
async fn workspace_reconcile_retries_only_the_pending_publication_for_a_current_admin() {
    let _guard = RestoreFetch::capture();
    let space = channels_space_uri_js(GROUP.into(), "default".into());
    let record = json!({
        "$type": "blue.catbird.chat.channel", "channelMode": "mls", "conversationId": CID,
        "sequencerDid": DS, "name": "General", "order": 12, "postPolicy": "allMembers",
        "historyVisibility": {"$type": "blue.catbird.chat.channel#historyFromJoin"},
        "joinAccess": {"$type": "blue.catbird.chat.channel#inviteLinkAccess",
            "inviteLinkId": OLD, "inviteSecret": "old", "mode": "approvalRequired"},
        "createdAt": "2026-12-31T00:00:00.000Z"
    });
    installPublicationFixture(GROUP, &space, RKEY, &record.to_string(), OWNER);
    let state = || serde_json::from_str::<Value>(&publicationFixtureState()).unwrap();
    SqliteConn::initialize_opfs().await.unwrap();
    seed_verified_replacement(&space);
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

//! Phase 1 Atmosphere Groups Workspaces & MLS Channels WASM binding tests.
//!
//! Exercises the pure exported `#[wasm_bindgen]` workspace helpers (actor identity routing,
//! personal MLS identity enforcement, workspace binding validation, two-way binding
//! verification, and canonical Space URIs) on `wasm32-unknown-unknown` inside Node.

#![cfg(target_arch = "wasm32")]

use catbird_mls_web::{
    channels_space_uri_js as channels_space_uri,
    require_personal_mls_identity_js as require_personal_mls_identity,
    resolve_mls_actor_identity_js as resolve_mls_actor_identity,
    validate_workspace_binding_js as validate_workspace_binding,
    verify_two_way_workspace_binding_js as verify_two_way_workspace_binding,
    workspace_space_uri_js as workspace_space_uri,
};
use serde_json::json;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::*;

fn js_obj(value: &serde_json::Value) -> JsValue {
    js_sys::JSON::parse(&value.to_string()).expect("valid JSON object")
}

#[wasm_bindgen_test]
fn workspace_space_uri_helpers_build_canonical_uris() {
    assert_eq!(
        workspace_space_uri("did:plc:grp123".into()),
        "at:space/did:plc:grp123/blue.catbird.chat.workspace/self"
    );
    assert_eq!(
        channels_space_uri("did:plc:grp123".into(), "default".into()),
        "at:space/did:plc:grp123/blue.catbird.chat.channels/default"
    );
}

#[wasm_bindgen_test]
fn session_routing_enforces_personal_identity_for_mls() {
    let personal = js_obj(&json!({
        "sessionDid": "did:plc:alice",
        "approvingMemberDid": null
    }));
    let actor = require_personal_mls_identity(personal.clone()).expect("personal session allowed");
    assert_eq!(actor, "did:plc:alice");

    let routing_js = resolve_mls_actor_identity(personal).expect("personal routing");
    let routing: serde_json::Value = serde_wasm_bindgen::from_value(routing_js).unwrap();
    assert_eq!(routing["PersonalAccount"]["actor_did"], "did:plc:alice");

    let group_session = js_obj(&json!({
        "sessionDid": "did:plc:grp123",
        "approvingMemberDid": "did:plc:alice"
    }));
    let routing_js = resolve_mls_actor_identity(group_session.clone()).expect("group routing");
    let routing: serde_json::Value = serde_wasm_bindgen::from_value(routing_js).unwrap();
    assert_eq!(
        routing["RouteToApprovingMember"]["group_did"],
        "did:plc:grp123"
    );
    assert_eq!(
        routing["RouteToApprovingMember"]["member_did"],
        "did:plc:alice"
    );

    let err = require_personal_mls_identity(group_session)
        .expect_err("group session must be rejected for personal MLS ops");
    assert!(err
        .as_string()
        .unwrap_or_default()
        .contains("GroupSessionMlsForbidden"));
}

#[wasm_bindgen_test]
fn workspace_binding_validation_and_two_way_verification() {
    let space_uri = channels_space_uri("did:plc:grp123".into(), "default".into());
    let binding = json!({
        "groupDid": "did:plc:grp123",
        "channelSpaceUri": space_uri,
        "channelRkey": "3k2a1b2c3d4e5",
        "channelMode": "mls",
        "postPolicy": "allMembers",
        "historyPolicy": "fromJoin"
    });
    validate_workspace_binding(js_obj(&binding)).expect("valid workspace binding");

    let verified_input = js_obj(&json!({
        "conversationId": "11111111-2222-4333-8444-555555555555",
        "sequencerDid": "did:web:chat.catbird.blue",
        "mlsBinding": binding,
        "metadataRoleAtOrigin": "admin",
        "observation": {
            "kind": "found",
            "groupDid": "did:plc:grp123",
            "channelSpaceUri": space_uri,
            "channelRkey": "3k2a1b2c3d4e5",
            "recordConversationId": "11111111-2222-4333-8444-555555555555",
            "recordSequencerDid": "did:web:chat.catbird.blue"
        }
    }));
    let status_js = verify_two_way_workspace_binding(verified_input).expect("verify binding");
    let status: serde_json::Value = serde_wasm_bindgen::from_value(status_js).unwrap();
    assert_eq!(status, json!("Verified"));

    let mismatch_input = js_obj(&json!({
        "conversationId": "11111111-2222-4333-8444-555555555555",
        "sequencerDid": "did:web:chat.catbird.blue",
        "mlsBinding": binding,
        "metadataRoleAtOrigin": "admin",
        "observation": {
            "kind": "found",
            "groupDid": "did:plc:grp123",
            "channelSpaceUri": space_uri,
            "channelRkey": "3k2a1b2c3d4e5",
            "recordConversationId": "99999999-2222-4333-8444-555555555555",
            "recordSequencerDid": "did:web:chat.catbird.blue"
        }
    }));
    let status_js = verify_two_way_workspace_binding(mismatch_input).expect("mismatch binding");
    let status: serde_json::Value = serde_wasm_bindgen::from_value(status_js).unwrap();
    assert!(
        status.get("UnverifiedWorkspaceBinding").is_some(),
        "expected UnverifiedWorkspaceBinding on mismatched conversationId, got {status}"
    );
}

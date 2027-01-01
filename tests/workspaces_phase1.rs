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
    assert!(
        catbird_mls_web::wasm_error::js_error_diagnostic(&err).contains("GroupSessionMlsForbidden")
    );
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

#[wasm_bindgen_test]
fn security_parity_binding_transition_timeline_and_join_add_guard() {
    use catbird_mls::groups::lifecycle::MemberRole;
    use catbird_mls::metadata::{
        validate_workspace_binding_transition, ChannelHistoryPolicy, ChannelPostPolicy,
        WorkspaceBinding,
    };
    use catbird_mls::workspaces::{
        build_channels_space_policy, ChannelHistoryVisibilityRecord, ChannelRecord,
        ChannelRoleTimeline, GroupRosterReconciler, JoinAddAdmissionDecision,
        PostPolicyCheckOutcome, WorkspaceChannelSpaceSnapshot, WorkspaceMembersSnapshot,
        CHANNEL_COLLECTION,
    };
    use std::collections::BTreeMap;

    let space_uri = channels_space_uri("did:plc:grp123".into(), "default".into());
    let b1 = WorkspaceBinding {
        group_did: "did:plc:grp123".into(),
        channel_space_uri: space_uri.clone(),
        channel_rkey: "3k2a1b2c3d4e5".into(),
        channel_mode: "mls".into(),
        history_policy: ChannelHistoryPolicy::FromJoin,
        history_rolling_days: None,
        post_policy: ChannelPostPolicy::AdminsOnly,
        predecessor_conversation_id: None,
    };
    let mut b2_same_group = b1.clone();
    b2_same_group.post_policy = ChannelPostPolicy::ModeratorsAndAdmins;

    // Defect #3 guard: non-admin (moderator) cannot set or alter workspaceBinding; admin can update within same groupDid.
    assert!(validate_workspace_binding_transition(None, Some(&b1), "moderator").is_err());
    assert!(
        validate_workspace_binding_transition(Some(&b1), Some(&b2_same_group), "moderator")
            .is_err()
    );
    assert!(
        validate_workspace_binding_transition(Some(&b1), Some(&b2_same_group), "admin").is_ok()
    );
    let mut b_wrong_group = b1.clone();
    b_wrong_group.group_did = "did:plc:evil999".into();
    b_wrong_group.channel_space_uri =
        channels_space_uri("did:plc:evil999".into(), "default".into());
    assert!(
        validate_workspace_binding_transition(Some(&b1), Some(&b_wrong_group), "admin").is_err()
    );

    // Defect #4 guard: ChannelRoleTimeline evaluates postPolicy deterministically for live & archive restore.
    let mut timeline = ChannelRoleTimeline::default();
    timeline
        .record_role(1, "did:plc:admin", MemberRole::Admin, true)
        .unwrap();
    timeline
        .record_role(1, "did:plc:mod", MemberRole::Moderator, true)
        .unwrap();
    timeline
        .record_role(1, "did:plc:member", MemberRole::Member, true)
        .unwrap();
    timeline
        .record_post_policy(1, ChannelPostPolicy::AdminsOnly)
        .unwrap();
    timeline
        .record_post_policy(10, ChannelPostPolicy::ModeratorsAndAdmins)
        .unwrap();
    timeline
        .record_role(20, "did:plc:mod", MemberRole::Member, true)
        .unwrap();

    assert!(matches!(
        timeline.evaluate_post_at_seq("did:plc:admin", 5, ChannelPostPolicy::AllMembers, None),
        PostPolicyCheckOutcome::Allowed { .. }
    ));
    assert!(matches!(
        timeline.evaluate_post_at_seq("did:plc:mod", 5, ChannelPostPolicy::AllMembers, None),
        PostPolicyCheckOutcome::Rejected { .. }
    ));
    assert!(matches!(
        timeline.evaluate_post_at_seq("did:plc:mod", 15, ChannelPostPolicy::AllMembers, None),
        PostPolicyCheckOutcome::Allowed { .. }
    ));
    assert!(matches!(
        timeline.evaluate_archived_post_at_seq(
            "did:plc:mod",
            15,
            ChannelPostPolicy::AllMembers,
            None
        ),
        PostPolicyCheckOutcome::Allowed { .. }
    ));
    assert!(matches!(
        timeline.evaluate_archived_post_at_seq(
            "did:plc:mod",
            25,
            ChannelPostPolicy::AllMembers,
            None
        ),
        PostPolicyCheckOutcome::Rejected { .. }
    ));

    // Defect #2 guard: §5.5 OD-1A Check (a) admits active member when policy grants read,
    // and refuses ejected member, non-admin metadata origin, or role-restricted policy mismatch.
    let mut members = BTreeMap::new();
    members.insert("did:plc:active".to_owned(), vec!["member".to_owned()]);
    let snapshot = WorkspaceMembersSnapshot {
        group_did: "did:plc:grp123".into(),
        members,
        role_definitions: BTreeMap::new(),
        channel_spaces: vec![WorkspaceChannelSpaceSnapshot {
            space_uri: space_uri.clone(),
            policy: build_channels_space_policy("default", false, &["member".to_owned()], &[])
                .unwrap(),
            channels: vec![(
                "3k2a1b2c3d4e5".into(),
                ChannelRecord {
                    record_type: CHANNEL_COLLECTION.into(),
                    channel_mode: "mls".into(),
                    conversation_id: "11111111-2222-4333-8444-555555555555".into(),
                    sequencer_did: "did:web:chat.catbird.blue".into(),
                    category_rkey: None,
                    name: "general".into(),
                    topic: None,
                    order: 0,
                    history_visibility: ChannelHistoryVisibilityRecord::FromJoin {},
                    post_policy: ChannelPostPolicy::AdminsOnly,
                    join_access: None,
                    archived: Some(false),
                    created_at: "2026-12-28T00:00:00.000Z".into(),
                },
            )],
        }],
    };
    let reconciler = GroupRosterReconciler::new();
    assert!(matches!(
        reconciler.verify_join_add_against_snapshot(
            &snapshot,
            &b1,
            Some("admin"),
            "11111111-2222-4333-8444-555555555555",
            "did:web:chat.catbird.blue",
            "did:plc:active",
        ),
        JoinAddAdmissionDecision::Admitted { .. }
    ));
    assert!(matches!(
        reconciler.verify_join_add_against_snapshot(
            &snapshot,
            &b1,
            Some("admin"),
            "11111111-2222-4333-8444-555555555555",
            "did:web:chat.catbird.blue",
            "did:plc:ejected",
        ),
        JoinAddAdmissionDecision::Refused { .. }
    ));
    assert!(matches!(
        reconciler.verify_join_add_against_snapshot(
            &snapshot,
            &b1,
            Some("moderator"),
            "11111111-2222-4333-8444-555555555555",
            "did:web:chat.catbird.blue",
            "did:plc:active",
        ),
        JoinAddAdmissionDecision::Refused { .. }
    ));

    // Burst-join recovery parity (#88/#89): once the server lists this device's own leaf
    // (`holds_leaf == true`), an open `joinAdd`/`add` record is superseded so
    // `ensure_own_leaf_recovery` falls through to `replace`, whereas `replace` stays open.
    use catbird_mls::client::chat_wire::own_leaf_recovery_superseded_by_own_leaf;
    let join_add = json!({ "recoveryKind": "joinAdd" });
    let add = json!({ "recoveryKind": "add" });
    let missing_kind = json!({});
    let replace = json!({ "recoveryKind": "replace" });
    assert!(!own_leaf_recovery_superseded_by_own_leaf(&join_add, false));
    assert!(!own_leaf_recovery_superseded_by_own_leaf(&add, false));
    assert!(!own_leaf_recovery_superseded_by_own_leaf(
        &missing_kind,
        false
    ));
    assert!(!own_leaf_recovery_superseded_by_own_leaf(&replace, false));
    assert!(own_leaf_recovery_superseded_by_own_leaf(&join_add, true));
    assert!(own_leaf_recovery_superseded_by_own_leaf(&add, true));
    assert!(own_leaf_recovery_superseded_by_own_leaf(
        &missing_kind,
        true
    ));
    assert!(!own_leaf_recovery_superseded_by_own_leaf(&replace, true));
}

//! External-crate API compatibility tests for `catbird_mls_web::security_policy`.
//!
//! Ensures the original positional public Rust signatures of
//! `verify_commit_manifest_and_authorization` and `validate_outbound_leave_fulfillment`
//! remain callable from external crates alongside their typed-parameter `*_with` counterparts.

use catbird_mls_web::security_policy::{
    validate_outbound_leave_fulfillment, verify_commit_manifest_and_authorization, CommitAuthError,
    CommitKindPolicy, StagedProposalSummary, VerifiedLeaveRequestRecord,
};
use serde_json::{json, Value};

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn legacy_verify_commit_manifest_and_authorization_signature_compiles_and_forwards() {
    type LegacyVerifyFn = fn(
        &str,
        CommitKindPolicy,
        i64,
        &Value,
        &StagedProposalSummary,
        &[(String, String)],
        Option<&Value>,
        Option<&VerifiedLeaveRequestRecord>,
        Option<&Value>,
    ) -> Result<(), CommitAuthError>;

    let verify_fn: LegacyVerifyFn = verify_commit_manifest_and_authorization;

    let cid = "convo-compat-1";
    let body = json!({
        "actorDid": "did:plc:bob",
        "actorDeviceId": "dev-b",
        "manifest": {
            "participantChanges": [],
            "leafChanges": [{
                "$type": "blue.catbird.chat.defs#removeLeaf",
                "userDid": "did:plc:carol",
                "deviceId": "dev-c",
            }],
        },
    });
    let proposals = StagedProposalSummary {
        adds: Vec::new(),
        removes: vec![("did:plc:carol".to_string(), "dev-c".to_string())],
    };
    let prior_leaves = vec![
        ("did:plc:alice".to_string(), "dev-a".to_string()),
        ("did:plc:bob".to_string(), "dev-b".to_string()),
        ("did:plc:carol".to_string(), "dev-c".to_string()),
    ];
    let roster_bob_admin = json!({
        "did:plc:alice": { "role": "admin", "status": "active" },
        "did:plc:bob": { "role": "admin", "status": "active" },
        "did:plc:carol": { "role": "member", "status": "active" },
    });

    assert!(verify_fn(
        cid,
        CommitKindPolicy::CommitTransition,
        5,
        &body,
        &proposals,
        &prior_leaves,
        Some(&roster_bob_admin),
        None,
        None,
    )
    .is_ok());

    assert!(matches!(
        verify_commit_manifest_and_authorization(
            cid,
            CommitKindPolicy::CommitTransition,
            5,
            &body,
            &proposals,
            &prior_leaves,
            None,
            None,
            None,
        ),
        Err(CommitAuthError::RosterUnverified { .. })
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn legacy_validate_outbound_leave_fulfillment_signature_compiles_and_forwards() {
    type LegacyValidateFn = fn(
        &str,
        Option<&str>,
        Option<&Value>,
        Option<&Value>,
        &str,
        &str,
        &str,
        Option<&VerifiedLeaveRequestRecord>,
        Option<&Value>,
    ) -> Result<(), CommitAuthError>;

    let validate_fn: LegacyValidateFn = validate_outbound_leave_fulfillment;

    let cid = "convo-compat-2";
    let req_id = "leave-compat-1";
    let coords = json!({
        "conversationId": cid,
        "generation": 0,
        "epoch": 3,
        "stateVersion": 7,
        "lifecycle": "active",
    });
    let roster = json!({
        "did:plc:alice": { "status": "active", "role": "admin" },
        "did:plc:bob": { "status": "active", "role": "member" },
    });
    let valid_record = VerifiedLeaveRequestRecord {
        conversation_id: cid.to_string(),
        leave_request_id: req_id.to_string(),
        requester_did: "did:plc:bob".to_string(),
        prior: coords.clone(),
        seq: 5,
        cancelled: false,
        issued_at_ms: None,
    };

    assert!(validate_fn(
        cid,
        Some("group"),
        Some(&coords),
        Some(&roster),
        "did:plc:alice",
        "did:plc:bob",
        req_id,
        Some(&valid_record),
        Some(&coords),
    )
    .is_ok());

    assert!(validate_outbound_leave_fulfillment(
        cid,
        Some("group"),
        Some(&coords),
        Some(&roster),
        "did:plc:alice",
        "did:plc:bob",
        req_id,
        None,
        None,
    )
    .is_err());
}

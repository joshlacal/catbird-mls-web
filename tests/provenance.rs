//! Provenance guards for vendored clean-chat artifacts.
//!
//! `src/generated/blue.catbird.chat.defs.json` (the strict projection schema)
//! and `tests/fixtures/*.json` (the approved signing-vector corpus) are copied
//! verbatim from the sealed catbird-mls input recorded by scripts/sync-chat-artifacts.py. These
//! tests fail closed if any vendored artifact drifts from the sibling, and they
//! validate every copied byte against the retained source revision and hash manifest.

#![cfg(not(target_arch = "wasm32"))]

use std::path::PathBuf;

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn sibling(path: &str) -> PathBuf {
    crate_root().join("../catbird-mls").join(path)
}

fn vendored(path: &str) -> PathBuf {
    crate_root().join(path)
}

fn read_bytes(path: &PathBuf) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

const VENDORED_ARTIFACTS: &[(&str, &str)] = &[
    (
        "src/generated/blue.catbird.chat.defs.json",
        "src/orchestrator/generated/blue.catbird.chat.defs.json",
    ),
    (
        "tests/fixtures/mls_chat_signing_domain_vectors.json",
        "src/orchestrator/generated/mls_chat_signing_domain_vectors.json",
    ),
    (
        "tests/fixtures/mls_chat_contract_vectors.json",
        "src/orchestrator/generated/mls_chat_contract_vectors.json",
    ),
    (
        "tests/fixtures/mls_chat_control_fingerprint_source.json",
        "src/orchestrator/generated/mls_chat_control_fingerprint_source.json",
    ),
];

#[test]
fn vendored_artifacts_match_pinned_sibling_byte_for_byte() {
    for (vendored_path, sibling_path) in VENDORED_ARTIFACTS {
        let vendored_bytes = read_bytes(&vendored(vendored_path));
        let sibling_bytes = read_bytes(&sibling(sibling_path));
        assert_eq!(
            sha256(&vendored_bytes),
            sha256(&sibling_bytes),
            "{vendored_path} must be byte-identical to the pinned sibling {sibling_path}"
        );
    }
}

fn pinned_sibling_file(revision: &str, source: &str) -> Vec<u8> {
    let sibling_dir = crate_root().join("../catbird-mls");
    let output = if sibling_dir.join(".jj").exists() {
        std::process::Command::new("jj")
            .current_dir(&sibling_dir)
            .args([
                "--ignore-working-copy",
                "file",
                "show",
                "-r",
                revision,
                source,
            ])
            .output()
            .unwrap()
    } else {
        std::process::Command::new("git")
            .current_dir(&sibling_dir)
            .args(["show", &format!("{revision}:{source}")])
            .output()
            .unwrap()
    };
    assert!(
        output.status.success(),
        "failed to read {source} at {revision} from {}: {}",
        sibling_dir.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

#[test]
fn vendored_artifacts_match_sealed_input_manifest() {
    let manifest: serde_json::Value = serde_json::from_slice(&read_bytes(&vendored(
        "tests/fixtures/chat-artifact-provenance.json",
    )))
    .unwrap();
    let revision = manifest["coreRevision"].as_str().unwrap();
    assert_eq!(revision.len(), 40);
    for entry in manifest["artifacts"].as_array().unwrap() {
        let output = read_bytes(&vendored(entry["target"].as_str().unwrap()));
        assert_eq!(sha256(&output), entry["sha256"].as_str().unwrap());
        let pinned = pinned_sibling_file(revision, entry["source"].as_str().unwrap());
        assert_eq!(pinned, output);
    }
    let schema: serde_json::Value = serde_json::from_slice(&read_bytes(&vendored(
        "src/generated/blue.catbird.chat.defs.json",
    )))
    .unwrap();
    for key in [
        "directRequestEntry",
        "directRequestAcceptanceEntry",
        "directRequestInventoryScope",
        "subscriptionMessage",
    ] {
        assert!(
            schema["defs"].get(key).is_some(),
            "Missing request contract {key}"
        );
    }
    for (name, field, expected) in [
        ("resetRequestBody", "newSequencerDid", "ref"),
        ("resetActivationBody", "newSequencerDid", "ref"),
        ("resetActivationBody", "newSequencerTerm", "integer"),
    ] {
        assert_eq!(schema["defs"][name]["properties"][field]["type"], expected);
    }
    let inv_props = &schema["defs"]["conversationInventoryState"]["properties"];
    assert!(
        inv_props.get("lastSeq").is_some(),
        "vendored conversationInventoryState must include lastSeq"
    );
    assert!(
        inv_props.get("pendingLeafRecoveryCount").is_some(),
        "vendored conversationInventoryState must include pendingLeafRecoveryCount"
    );
}

#[test]
fn service_auth_audience_and_inventory_schema_match_partridge_contract() {
    assert_eq!(
        catbird_mls_web::security_policy::format_ds_service_auth_audience(
            "did:web:chat.catbird.blue"
        )
        .unwrap(),
        "did:web:chat.catbird.blue#atproto_mls"
    );
    let schema_bytes = read_bytes(&vendored("src/generated/blue.catbird.chat.defs.json"));
    assert_eq!(
        sha256(&schema_bytes),
        "ccdd7273df3b71187cb82b7f2ca3db3f92be6289fa5fddfdfd4163cf8097c55b",
        "vendored blue.catbird.chat.defs.json must match the sealed Partridge PetrelCatbird schema"
    );
    let schema: serde_json::Value = serde_json::from_slice(&schema_bytes).unwrap();
    assert_eq!(schema["lexicon"].as_u64(), Some(1));
    assert_eq!(schema["id"].as_str(), Some("blue.catbird.chat.defs"));
    assert!(
        schema["defs"].get("recoveryChainProof").is_some(),
        "Partridge blue.catbird.chat.defs.json must include recoveryChainProof"
    );
    let inv_props = &schema["defs"]["conversationInventoryState"]["properties"];
    assert_eq!(inv_props["lastSeq"]["type"].as_str(), Some("integer"));
    assert_eq!(
        inv_props["pendingLeafRecoveryCount"]["type"].as_str(),
        Some("integer")
    );
}

fn workflow_top_level_env(yaml: &str) -> std::collections::BTreeMap<String, String> {
    let mut env = std::collections::BTreeMap::new();
    let mut in_env = false;
    for line in yaml.lines() {
        if line == "env:" {
            in_env = true;
            continue;
        }
        if !in_env {
            continue;
        }
        if line.is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            break;
        }
        if let Some((key, value)) = line.trim().split_once(':') {
            let value = value.trim().trim_matches('\'').trim_matches('"');
            env.insert(key.trim().to_string(), value.to_string());
        }
    }
    env
}

#[test]
fn wasm_package_provenance_names_the_vendored_core_revision() {
    let manifest: serde_json::Value = serde_json::from_slice(&read_bytes(&vendored(
        "tests/fixtures/chat-artifact-provenance.json",
    )))
    .unwrap();
    let package = &manifest["wasmPackage"];
    assert_eq!(
        package["coreRevision"], manifest["coreRevision"],
        "pkg/ build provenance must name the same catbird-mls revision as the vendored artifacts"
    );
    for key in [
        "coreRevision",
        "labyrinthRevision",
        "catbirdAtprotoRevision",
        "petrelRevision",
        "petrelCatbirdRevision",
    ] {
        let id = package[key]
            .as_str()
            .unwrap_or_else(|| panic!("missing {key}"));
        assert!(
            id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit()),
            "{key} must be a full commit id"
        );
    }
    // Both workflow checkouts must compile against the same five siblings
    // as the release package. A green build using an older checkout is stale.
    for workflow in ["ci.yml", "rustdoc-pages.yml"] {
        let yaml =
            std::fs::read_to_string(vendored(&format!(".github/workflows/{workflow}"))).unwrap();
        let env_vars = workflow_top_level_env(&yaml);
        for (repo, field) in [
            ("catbird-mls", "coreRevision"),
            ("catbird-atproto", "catbirdAtprotoRevision"),
            ("labyrinth", "labyrinthRevision"),
            ("Petrel", "petrelRevision"),
            ("PetrelCatbird", "petrelCatbirdRevision"),
        ] {
            let expected = package[field].as_str().unwrap();
            let key = format!("repository: joshlacal/{repo}");
            let mut lines = yaml.lines().map(str::trim);
            let mut occurrences = 0usize;
            while let Some(line) = lines.next() {
                if line != key {
                    continue;
                }
                occurrences += 1;
                let ref_line = lines
                    .next()
                    .unwrap_or_else(|| panic!("{workflow} missing ref line after {key}"));
                let raw_ref = ref_line
                    .strip_prefix("ref:")
                    .map(str::trim)
                    .unwrap_or_else(|| {
                        panic!("{workflow} expected ref after {key}, found {ref_line:?}")
                    });
                let resolved = raw_ref
                    .strip_prefix("${{")
                    .and_then(|s| s.strip_suffix("}}"))
                    .and_then(|expr| expr.trim().strip_prefix("env."))
                    .map(|var| {
                        env_vars
                            .get(var)
                            .unwrap_or_else(|| {
                                panic!("{workflow} references undefined env.{var} for {repo}")
                            })
                            .as_str()
                    })
                    .unwrap_or(raw_ref);
                assert_eq!(resolved, expected, "{workflow} has stale {repo} revision");
            }
            assert!(occurrences > 0, "{workflow} missing {repo}");
        }
    }
    let wasm = package["files"]["catbird_mls_web_bg.wasm"]
        .as_str()
        .expect("wasm SHA-256 recorded");
    assert!(wasm.len() == 64 && wasm.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[test]
fn vendored_fixture_corpus_matches_approved_counts() {
    let signing: serde_json::Value = serde_json::from_slice(&read_bytes(&vendored(
        "tests/fixtures/mls_chat_signing_domain_vectors.json",
    )))
    .expect("signing-domain vectors are valid JSON");
    assert_eq!(
        signing["cases"].as_array().expect("cases").len(),
        11,
        "signing-domain corpus must match the sealed 11-case input"
    );
    assert_eq!(
        signing["_catbird_mls_provenance"]["vectorSetCount"].as_u64(),
        Some(25),
        "signing-domain corpus must belong to the sealed 25-case vector set"
    );

    let contract: serde_json::Value = serde_json::from_slice(&read_bytes(&vendored(
        "tests/fixtures/mls_chat_contract_vectors.json",
    )))
    .expect("contract vectors are valid JSON");
    assert_eq!(
        contract["controlEntryFingerprints"]["cases"]
            .as_array()
            .expect("control cases")
            .len(),
        13,
        "control corpus must stay at the approved 13 cases"
    );

    let control: serde_json::Value = serde_json::from_slice(&read_bytes(&vendored(
        "tests/fixtures/mls_chat_control_fingerprint_source.json",
    )))
    .expect("control fingerprint source is valid JSON");
    assert_eq!(
        control["cases"].as_array().expect("cases").len(),
        13,
        "control fingerprint source must stay at the approved 13 cases"
    );
}

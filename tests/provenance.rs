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

const VENDORED_ARTIFACTS: &[(&str, &str)] = &[(
    "src/generated/blue.catbird.chat.defs.json",
    "src/chat_v2/transcript/vectors/blue.catbird.chat.defs.json",
)];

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
        let entry_rev = entry
            .get("sourceRevision")
            .and_then(|v| v.as_str())
            .unwrap_or(revision);
        // Live artifacts pinned to `coreRevision` are always verified against the checked-out
        // sibling; historical pre-deletion corpus fixtures verify against sibling history whenever
        // full history is present (e.g. local jj/git checkouts), while shallow CI checkouts still
        // enforce exact SHA-256 and corpus counts above.
        if entry_rev == revision || crate_root().join("../catbird-mls/.jj").exists() {
            let pinned = pinned_sibling_file(entry_rev, entry["source"].as_str().unwrap());
            assert_eq!(pinned, output);
        }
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
        "9a3511ca41697819b6000db23e674584375e180708f49f458f7269519f1a44b4",
        "vendored blue.catbird.chat.defs.json must match the sealed Wave 0 Atmosphere Groups PetrelCatbird schema"
    );
    let schema: serde_json::Value = serde_json::from_slice(&schema_bytes).unwrap();
    assert_eq!(schema["lexicon"].as_u64(), Some(1));
    assert_eq!(schema["id"].as_str(), Some("blue.catbird.chat.defs"));
    assert!(
        schema["defs"].get("recoveryChainProof").is_some(),
        "Partridge blue.catbird.chat.defs.json must include recoveryChainProof"
    );
    assert!(
        schema["defs"].get("workspaceBinding").is_some(),
        "Wave 0 Atmosphere Groups blue.catbird.chat.defs.json must include workspaceBinding"
    );
    let inv_props = &schema["defs"]["conversationInventoryState"]["properties"];
    assert_eq!(inv_props["lastSeq"]["type"].as_str(), Some("integer"));
    assert_eq!(
        inv_props["pendingLeafRecoveryCount"]["type"].as_str(),
        Some("integer")
    );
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
    // Every sibling checkout block across both workflows must load its ref from
    // scripts/sibling-refs.sh rather than duplicating hardcoded 40-char SHAs.
    for (workflow, expected_jobs) in [("ci.yml", 3usize), ("rustdoc-pages.yml", 1usize)] {
        let yaml =
            std::fs::read_to_string(vendored(&format!(".github/workflows/{workflow}"))).unwrap();
        let loader_invocations = yaml
            .lines()
            .filter(|line| line.contains("scripts/sibling-refs.sh"))
            .count();
        assert_eq!(
            loader_invocations, expected_jobs,
            "{workflow} must invoke scripts/sibling-refs.sh in all {expected_jobs} job(s)"
        );
        let trimmed_lines: Vec<&str> = yaml.lines().map(str::trim).collect();
        for (repo, env_var) in [
            ("catbird-mls", "CATBIRD_MLS_REF"),
            ("catbird-atproto", "CATBIRD_ATPROTO_REF"),
            ("labyrinth", "LABYRINTH_REF"),
            ("Petrel", "PETREL_REF"),
            ("PetrelCatbird", "PETREL_CATBIRD_REF"),
        ] {
            let repo_line = format!("repository: joshlacal/{repo}");
            let expected_ref = format!("ref: ${{{{ env.{env_var} }}}}");
            let mut matches = 0usize;
            for (idx, line) in trimmed_lines.iter().enumerate() {
                if *line == repo_line {
                    matches += 1;
                    let next_ref = trimmed_lines.get(idx + 1).copied();
                    assert_eq!(
                        next_ref,
                        Some(expected_ref.as_str()),
                        "{workflow} checkout #{matches} for {repo} must use {expected_ref} instead of a hardcoded SHA"
                    );
                }
            }
            assert_eq!(
                matches, expected_jobs,
                "{workflow} must check out {repo} in all {expected_jobs} job(s)"
            );
        }
        // Reject any hardcoded 40-char commit SHA on a `ref:` line anywhere in the workflow.
        for (idx, line) in trimmed_lines.iter().enumerate() {
            if let Some(value) = line.strip_prefix("ref:") {
                let value = value.trim().trim_matches(|c| c == '\'' || c == '"');
                assert!(
                    !(value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit())),
                    "{workflow} line {} has a hardcoded 40-character ref SHA: {value}",
                    idx + 1
                );
            }
        }
    }
    let rustdoc_yaml =
        std::fs::read_to_string(vendored(".github/workflows/rustdoc-pages.yml")).unwrap();
    assert!(
        !rustdoc_yaml.contains("agy/catbird-mls-web-labyrinth-20261120"),
        "rustdoc-pages.yml must not reference the stale feature branch"
    );
    assert!(
        rustdoc_yaml.contains("branches: [main]"),
        "rustdoc-pages.yml must trigger push builds only on main"
    );
    assert!(
        rustdoc_yaml.contains("github.ref == 'refs/heads/main'"),
        "rustdoc-pages.yml deploy job must be restricted to refs/heads/main"
    );
    // Verify the loader script itself resolves the exact five sibling commits offline.
    let loader_output = std::process::Command::new("bash")
        .current_dir(crate_root())
        .env("SIBLING_REFS_OFFLINE", "1")
        .env("GITHUB_STEP_SUMMARY", "/dev/null")
        .args(["scripts/sibling-refs.sh", "pinned"])
        .output()
        .expect("run scripts/sibling-refs.sh pinned offline");
    assert!(
        loader_output.status.success(),
        "scripts/sibling-refs.sh failed offline: {}",
        String::from_utf8_lossy(&loader_output.stderr)
    );
    let stdout = String::from_utf8(loader_output.stdout).expect("utf-8 loader output");
    let emitted: std::collections::BTreeMap<&str, &str> = stdout
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    for (env_var, field) in [
        ("CATBIRD_MLS_REF", "coreRevision"),
        ("CATBIRD_ATPROTO_REF", "catbirdAtprotoRevision"),
        ("LABYRINTH_REF", "labyrinthRevision"),
        ("PETREL_REF", "petrelRevision"),
        ("PETREL_CATBIRD_REF", "petrelCatbirdRevision"),
    ] {
        assert_eq!(
            emitted.get(env_var).copied(),
            package[field].as_str(),
            "scripts/sibling-refs.sh emitted unexpected {env_var}"
        );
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

//! Target-independent Catbird Chat protocol constants, capabilities profile,
//! and local storage generation-stamp validation for OpenMLS `0.10.0-rc.1` /
//! IETF draft PQ cipher suite `0x0010`.

use openmls::prelude::{Capabilities, Ciphersuite, CredentialType, ProtocolVersion};

/// Canonical Catbird Chat MLS cipher suite (`draft-ietf-mls-pq-ciphersuites-08` code point `0x0010`):
/// MLKEM768-X25519 (KEM `0x647a`), HKDF-SHA256 (`0x0001`), AES-128-GCM (`0x0001`), SHA-256, Ed25519.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;

/// Numeric IETF draft-08 wire code point for [`CIPHERSUITE`].
pub const CIPHERSUITE_ID: u16 = 0x0010;

/// Canonical lexicon / JSON capability string for [`CIPHERSUITE`].
pub const CIPHERSUITE_NAME: &str = "MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519";

/// `account_meta` key storing the local database's chat data generation stamp.
pub const CHAT_DATA_GENERATION_KEY: &str = "chat_data_generation";

/// Data generation stamp for the `0x0010` clean-slate pre-launch cutover.
/// Any pre-cutover (`0x004D`) OPFS database lacks this stamp (or carries an older
/// generation) and must trigger a clean local reset on open.
pub const CHAT_DATA_GENERATION: &str = "2026-12-pq0010";

/// `account_meta` key gating the encrypted local SQLite database format.
pub const LOCAL_STATE_FORMAT_KEY: &str = "local_state_format_version";

/// Local SQLite format version for the `0x0010` cutover (pre-cutover `0x004D` DBs are 0 or 1).
pub const LOCAL_STATE_FORMAT_VERSION: u32 = 2;

/// Number of canonical tables in `catbird_mls::storage::UNIFIED_SCHEMA_TABLES`.
pub const UNIFIED_SCHEMA_TABLE_COUNT: usize = 15;

/// Canonical 15 unified schema table names (`Spec §6.1`).
pub const UNIFIED_SCHEMA_TABLES: &[&str; UNIFIED_SCHEMA_TABLE_COUNT] = &[
    "openmls_kv",
    "account_meta",
    "conversations",
    "messages",
    "requests",
    "participant_profiles",
    "group_metadata_cache",
    "epoch_secrets",
    "sequencer_receipts",
    "recovery_state",
    "pending_ops",
    "mutation_journal",
    "routing_cache",
    "labyrinth_state",
    "labyrinth_queue",
];

/// Closed "clean leaf" capabilities profile required by `mls-ds`
/// (`validate_clean_leaf_shape`): MLS 1.0 only, cipher suite `0x0010` only,
/// empty leaf extensions, empty custom proposals, and `Basic` credentials only.
///
/// OpenMLS `0.10` (`#2205`) removes implicit capability defaults and defaults
/// `CapabilitiesPolicy` to `Reject`, so every list is set explicitly.
pub fn clean_leaf_capabilities() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

/// Outcome of validating an opening SQLite database against
/// [`LOCAL_STATE_FORMAT_VERSION`] and [`CHAT_DATA_GENERATION`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalStateOpenAction {
    /// Brand-new database (`0` user tables): initialize `UNIFIED_SCHEMA_DDL`
    /// and stamp [`LOCAL_STATE_FORMAT_KEY`] and [`CHAT_DATA_GENERATION_KEY`].
    InitializeAndStamp,
    /// Existing database matching the current format version and data generation.
    OpenExisting,
}

/// Returned when an existing local OPFS/SQLite database predates
/// [`CHAT_DATA_GENERATION`] (for example, a pre-cutover `0x004D` database) or
/// carries an incompatible format version, signaling that a local reset is required.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "Unsupported local chat data generation (format={found_format}, required_format={required_format}, generation={found_generation:?}, required_generation={required_generation:?}); local reset required"
)]
pub struct UnsupportedDataGenerationError {
    pub found_format: u32,
    pub required_format: u32,
    pub found_generation: Option<String>,
    pub required_generation: &'static str,
}

/// Inspect table counts and `account_meta` stamps from an opening SQLite database.
pub fn validate_local_state_generation(
    existing_user_tables: usize,
    existing_unified_tables: usize,
    stored_format_version: Option<&str>,
    stored_generation: Option<&str>,
) -> Result<LocalStateOpenAction, UnsupportedDataGenerationError> {
    if existing_user_tables == 0 {
        return Ok(LocalStateOpenAction::InitializeAndStamp);
    }

    let found_format = if existing_unified_tables == UNIFIED_SCHEMA_TABLE_COUNT {
        stored_format_version
            .and_then(|value| value.trim().parse::<u32>().ok())
            .unwrap_or(0)
    } else {
        0
    };
    let found_generation = if existing_unified_tables == UNIFIED_SCHEMA_TABLE_COUNT {
        stored_generation
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    } else {
        None
    };

    if found_format != LOCAL_STATE_FORMAT_VERSION
        || found_generation.as_deref() != Some(CHAT_DATA_GENERATION)
    {
        return Err(UnsupportedDataGenerationError {
            found_format,
            required_format: LOCAL_STATE_FORMAT_VERSION,
            found_generation,
            required_generation: CHAT_DATA_GENERATION,
        });
    }

    Ok(LocalStateOpenAction::OpenExisting)
}

/// Summary of an account-wide `OwnerMailbox` archive restore pass, matching desktop
/// `catmos`'s `LabyrinthArchiveRestoreSummary` JSON contract.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LabyrinthArchiveRestoreSummary {
    pub conversations_discovered: u32,
    pub conversations_restored: u32,
    pub messages_restored: u32,
    pub errors: Vec<String>,
}

/// Merge candidate conversation IDs from local conversations, `conversation_kind:*`
/// `account_meta` keys, and `OwnerMailbox` read states into a deterministic deduplicated list.
pub fn collect_archive_candidate_conversation_ids(
    local_ids: impl IntoIterator<Item = String>,
    account_meta_kind_keys: impl IntoIterator<Item = String>,
    read_state_ids: impl IntoIterator<Item = String>,
) -> Vec<String> {
    let mut ids = std::collections::BTreeSet::new();
    for id in local_ids {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            ids.insert(trimmed.to_owned());
        }
    }
    for key in account_meta_kind_keys {
        if let Some(cid) = key.strip_prefix("conversation_kind:") {
            let trimmed = cid.trim();
            if !trimmed.is_empty() {
                ids.insert(trimmed.to_owned());
            }
        }
    }
    for id in read_state_ids {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            ids.insert(trimmed.to_owned());
        }
    }
    ids.into_iter().collect()
}

/// Remote Labyrinth archive presence and registered recovery methods returned by
/// `WasmMlsClient::labyrinthRecoveryPresence`.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct WasmLabyrinthRecoveryPresence {
    pub local_state: bool,
    pub mailbox_epoch: bool,
    pub pds_head: bool,
    pub ds_head: bool,
    pub archive_exists: bool,
    pub requires_recovery: bool,
    pub has_recovery_code: bool,
    pub has_passkey_prf: bool,
    pub recovery_methods: Vec<String>,
}

impl WasmLabyrinthRecoveryPresence {
    /// Construct a presence summary from independent local/remote signals and discovered
    /// virtual-device recovery mechanisms.
    pub fn from_signals(
        local_state: bool,
        mailbox_epoch: bool,
        pds_head: bool,
        ds_head: bool,
        methods: impl IntoIterator<Item = String>,
    ) -> Self {
        let archive_exists = mailbox_epoch || pds_head || ds_head;
        let requires_recovery = !local_state && archive_exists;
        let mut unique = std::collections::BTreeSet::new();
        for method in methods {
            let trimmed = method.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                unique.insert(trimmed);
            }
        }
        let has_recovery_code = unique.contains("code");
        let has_passkey_prf = unique.contains("passkey");
        Self {
            local_state,
            mailbox_epoch,
            pds_head,
            ds_head,
            archive_exists,
            requires_recovery,
            has_recovery_code,
            has_passkey_prf,
            recovery_methods: unique.into_iter().collect(),
        }
    }
}

/// Extract normalized virtual-device recovery mechanisms and optional pagination cursor
/// from a `com.atproto.space.listRecords` JSON payload for `blue.catbird.partridge.virtualDevice`.
pub fn extract_recovery_methods_from_list_records(body: &[u8]) -> (Vec<String>, Option<String>) {
    let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(body) else {
        return (Vec::new(), None);
    };
    let cursor = parsed
        .get("cursor")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(ToOwned::to_owned);
    let mut methods = Vec::new();
    if let Some(records) = parsed.get("records").and_then(serde_json::Value::as_array) {
        for record in records {
            let Some(mechanism) = record
                .get("value")
                .and_then(|v| v.get("mechanism"))
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            let normalized = mechanism.trim().to_ascii_lowercase();
            if matches!(normalized.as_str(), "code" | "passkey" | "keychain" | "otc") {
                methods.push(normalized);
            }
        }
    }
    (methods, cursor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
    use openmls::prelude::*;
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_libcrux_crypto::Provider;
    use openmls_traits::{crypto::OpenMlsCrypto, types::HashType, OpenMlsProvider};

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn ciphersuite_0x0010_matches_draft08_parameters_and_libcrux_support() {
        assert_eq!(u16::from(CIPHERSUITE), CIPHERSUITE_ID);
        assert_eq!(CIPHERSUITE_ID, 0x0010);
        assert_eq!(
            Ciphersuite::try_from(0x0010u16).expect("0x0010 decodes"),
            CIPHERSUITE
        );
        assert!(
            Ciphersuite::try_from(0x004Fu16).is_err(),
            "provisional 0x004F must no longer decode once renumbered to 0x0010"
        );
        assert_eq!(CIPHERSUITE.hpke_kem_algorithm() as u16, 0x647a);
        assert_eq!(CIPHERSUITE.hpke_kdf_algorithm() as u16, 0x0001);
        assert_eq!(CIPHERSUITE.hpke_aead_algorithm() as u16, 0x0001);
        assert_eq!(CIPHERSUITE.hash_algorithm(), HashType::Sha2_256);
        assert_eq!(CIPHERSUITE.signature_algorithm(), SignatureScheme::ED25519);

        let provider = Provider::new().expect("libcrux provider initializes");
        assert!(
            provider
                .crypto()
                .supported_ciphersuites()
                .contains(&CIPHERSUITE),
            "openmls_libcrux_crypto must advertise 0x0010"
        );
        assert!(
            provider.crypto().supports(CIPHERSUITE).is_ok(),
            "openmls_libcrux_crypto must support 0x0010"
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn ciphersuite_0x0010_libcrux_group_create_welcome_encrypt_decrypt_roundtrip() {
        let alice_provider = Provider::new().expect("alice libcrux provider");
        let bob_provider = Provider::new().expect("bob libcrux provider");

        let alice_signer =
            SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("alice ed25519 key");
        alice_signer
            .store(alice_provider.storage())
            .expect("store alice signer");
        let alice_cred = CredentialWithKey {
            credential: BasicCredential::new(b"did:plc:alice#device-1".to_vec()).into(),
            signature_key: alice_signer.public().into(),
        };

        let bob_signer =
            SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("bob ed25519 key");
        bob_signer
            .store(bob_provider.storage())
            .expect("store bob signer");
        let bob_cred = CredentialWithKey {
            credential: BasicCredential::new(b"did:plc:bob#device-1".to_vec()).into(),
            signature_key: bob_signer.public().into(),
        };

        let caps = clean_leaf_capabilities();
        assert_eq!(caps.versions(), &[ProtocolVersion::Mls10]);
        assert_eq!(caps.ciphersuites(), &[CIPHERSUITE.into()]);
        assert!(caps.extensions().is_empty());
        assert!(caps.proposals().is_empty());
        assert_eq!(caps.credentials(), &[CredentialType::Basic]);

        let create_config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .capabilities(caps.clone())
            .use_ratchet_tree_extension(true)
            .build();
        let mut alice_group =
            MlsGroup::new(&alice_provider, &alice_signer, &create_config, alice_cred)
                .expect("alice creates 0x0010 group");
        assert_eq!(alice_group.ciphersuite(), CIPHERSUITE);

        let bob_kp_bundle = KeyPackage::builder()
            .leaf_node_capabilities(caps)
            .build(CIPHERSUITE, &bob_provider, &bob_signer, bob_cred)
            .expect("bob builds 0x0010 key package");
        let bob_kp_bytes = bob_kp_bundle
            .key_package()
            .tls_serialize_detached()
            .expect("serialize key package");
        let bob_kp_verified = KeyPackageIn::tls_deserialize_exact(&bob_kp_bytes)
            .expect("deserialize key package")
            .validate(alice_provider.crypto(), ProtocolVersion::Mls10)
            .expect("validate 0x0010 key package");
        assert_eq!(bob_kp_verified.ciphersuite(), CIPHERSUITE);

        let (_commit, welcome_out, _group_info) = alice_group
            .add_members(&alice_provider, &alice_signer, &[bob_kp_verified])
            .expect("alice adds bob");
        alice_group
            .merge_pending_commit(&alice_provider)
            .expect("alice merges add commit");

        let welcome_bytes = welcome_out
            .tls_serialize_detached()
            .expect("serialize welcome");
        let welcome_in = match MlsMessageIn::tls_deserialize_exact(&welcome_bytes)
            .expect("deserialize welcome")
            .extract()
        {
            MlsMessageBodyIn::Welcome(welcome) => welcome,
            other => panic!("expected Welcome, got {other:?}"),
        };

        let join_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let mut bob_group =
            StagedWelcome::new_from_welcome(&bob_provider, &join_config, welcome_in, None)
                .expect("bob stages 0x0010 welcome")
                .into_group(&bob_provider)
                .expect("bob joins 0x0010 group");
        assert_eq!(bob_group.ciphersuite(), CIPHERSUITE);
        assert_eq!(bob_group.epoch(), alice_group.epoch());

        // Verify OpenMLS 0.10 #2202 ExportedSecret::as_slice() agrees across members.
        let alice_export = alice_group
            .export_secret(alice_provider.crypto(), "catbird-0x0010-kat", b"ctx", 32)
            .expect("alice export_secret");
        let bob_export = bob_group
            .export_secret(bob_provider.crypto(), "catbird-0x0010-kat", b"ctx", 32)
            .expect("bob export_secret");
        assert_eq!(alice_export.as_slice().len(), 32);
        assert_eq!(alice_export.as_slice(), bob_export.as_slice());

        // Alice -> Bob AES-128-GCM application message roundtrip.
        let alice_plaintext = b"hello 0x0010 MLKEM768-X25519 AES-128-GCM";
        let alice_ct = alice_group
            .create_message(&alice_provider, &alice_signer, alice_plaintext)
            .expect("alice encrypts")
            .tls_serialize_detached()
            .expect("serialize alice msg");
        let alice_proto = match MlsMessageIn::tls_deserialize_exact(&alice_ct)
            .expect("deserialize alice msg")
            .extract()
        {
            MlsMessageBodyIn::PrivateMessage(pm) => ProtocolMessage::from(pm),
            other => panic!("expected PrivateMessage, got {other:?}"),
        };
        let bob_received = bob_group
            .process_message(&bob_provider, alice_proto)
            .expect("bob decrypts alice msg");
        match bob_received.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                assert_eq!(app.into_bytes(), alice_plaintext);
            }
            other => panic!("expected ApplicationMessage, got {other:?}"),
        }

        // Bob -> Alice AES-128-GCM application message roundtrip.
        let bob_plaintext = b"ack from bob over 0x0010";
        let bob_ct = bob_group
            .create_message(&bob_provider, &bob_signer, bob_plaintext)
            .expect("bob encrypts")
            .tls_serialize_detached()
            .expect("serialize bob msg");
        let bob_proto = match MlsMessageIn::tls_deserialize_exact(&bob_ct)
            .expect("deserialize bob msg")
            .extract()
        {
            MlsMessageBodyIn::PrivateMessage(pm) => ProtocolMessage::from(pm),
            other => panic!("expected PrivateMessage, got {other:?}"),
        };
        let alice_received = alice_group
            .process_message(&alice_provider, bob_proto)
            .expect("alice decrypts bob msg");
        match alice_received.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                assert_eq!(app.into_bytes(), bob_plaintext);
            }
            other => panic!("expected ApplicationMessage, got {other:?}"),
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn openmls_0_10_capabilities_reject_missing_credential_type() {
        let provider = Provider::new().expect("libcrux provider");
        let signer =
            SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).expect("ed25519 signer");
        signer.store(provider.storage()).expect("store signer");
        let cred = CredentialWithKey {
            credential: BasicCredential::new(b"did:plc:alice#dev".to_vec()).into(),
            signature_key: signer.public().into(),
        };

        // Without explicit `CredentialType::Basic`, OpenMLS 0.10's default Reject policy fails.
        let incomplete_caps = Capabilities::builder()
            .ciphersuites(vec![CIPHERSUITE])
            .build();
        let failed = KeyPackage::builder()
            .leaf_node_capabilities(incomplete_caps)
            .build(CIPHERSUITE, &provider, &signer, cred.clone());
        assert!(
            failed.is_err(),
            "OpenMLS 0.10 must reject Capabilities missing Basic credential under default Reject policy"
        );

        let succeeded = KeyPackage::builder()
            .leaf_node_capabilities(clean_leaf_capabilities())
            .build(CIPHERSUITE, &provider, &signer, cred);
        assert!(succeeded.is_ok(), "clean_leaf_capabilities must succeed");
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn chat_data_generation_detects_old_0x004d_db_and_accepts_fresh_pq0010() {
        // Brand-new empty DB -> initialize schema and stamp generation.
        assert_eq!(
            validate_local_state_generation(0, 0, None, None),
            Ok(LocalStateOpenAction::InitializeAndStamp)
        );

        // Fresh 2026-12-pq0010 DB reopened -> opens cleanly.
        assert_eq!(
            validate_local_state_generation(
                UNIFIED_SCHEMA_TABLE_COUNT,
                UNIFIED_SCHEMA_TABLE_COUNT,
                Some("2"),
                Some(CHAT_DATA_GENERATION),
            ),
            Ok(LocalStateOpenAction::OpenExisting)
        );

        // Pre-cutover 0x004D DB with format version 1 and no generation stamp -> reset required.
        let legacy_v1 = validate_local_state_generation(
            UNIFIED_SCHEMA_TABLE_COUNT,
            UNIFIED_SCHEMA_TABLE_COUNT,
            Some("1"),
            None,
        )
        .expect_err("format v1 0x004D DB must be rejected");
        assert_eq!(legacy_v1.found_format, 1);
        assert_eq!(legacy_v1.required_format, LOCAL_STATE_FORMAT_VERSION);
        assert_eq!(legacy_v1.found_generation, None);
        assert_eq!(legacy_v1.required_generation, CHAT_DATA_GENERATION);
        assert!(legacy_v1.to_string().contains("local reset required"));

        // Pre-cutover 0x004D DB with no format version and no generation stamp -> reset required.
        let legacy_unstamped = validate_local_state_generation(
            UNIFIED_SCHEMA_TABLE_COUNT,
            UNIFIED_SCHEMA_TABLE_COUNT,
            None,
            None,
        )
        .expect_err("unstamped 0x004D DB must be rejected");
        assert_eq!(legacy_unstamped.found_format, 0);
        assert_eq!(legacy_unstamped.found_generation, None);

        // Mismatched generation string even with bumped format version -> reset required.
        let wrong_gen = validate_local_state_generation(
            UNIFIED_SCHEMA_TABLE_COUNT,
            UNIFIED_SCHEMA_TABLE_COUNT,
            Some("2"),
            Some("2026-07-xwing004d"),
        )
        .expect_err("mismatched generation must be rejected");
        assert_eq!(
            wrong_gen.found_generation.as_deref(),
            Some("2026-07-xwing004d")
        );

        // Partial/legacy non-unified schema -> reset required.
        let partial = validate_local_state_generation(4, 2, Some("2"), Some(CHAT_DATA_GENERATION))
            .expect_err("incomplete legacy schema must be rejected");
        assert_eq!(partial.found_format, 0);
        assert_eq!(partial.found_generation, None);
    }

    #[test]
    fn collect_archive_candidate_conversation_ids_merges_and_deduplicates() {
        let candidates = collect_archive_candidate_conversation_ids(
            vec![
                " convo-b ".to_string(),
                "".to_string(),
                "convo-a".to_string(),
            ],
            vec![
                "conversation_kind:convo-c".to_string(),
                "conversation_kind: convo-a ".to_string(),
                "conversation_kind:   ".to_string(),
                "other_meta:ignored".to_string(),
            ],
            vec![
                "convo-d".to_string(),
                "convo-b".to_string(),
                "  ".to_string(),
            ],
        );
        assert_eq!(candidates, vec!["convo-a", "convo-b", "convo-c", "convo-d"]);
    }

    #[test]
    fn archive_restore_summary_serializes_as_camel_case() {
        let summary = LabyrinthArchiveRestoreSummary {
            conversations_discovered: 3,
            conversations_restored: 2,
            messages_restored: 17,
            errors: vec!["convo-3: timeout".to_string()],
        };
        let value = serde_json::to_value(&summary).expect("serialize summary");
        assert_eq!(
            value,
            serde_json::json!({
                "conversationsDiscovered": 3,
                "conversationsRestored": 2,
                "messagesRestored": 17,
                "errors": ["convo-3: timeout"],
            })
        );
    }

    #[test]
    fn recovery_presence_computes_archive_and_methods_flags() {
        let absent = WasmLabyrinthRecoveryPresence::from_signals(
            false,
            false,
            false,
            false,
            std::iter::empty(),
        );
        assert!(!absent.archive_exists);
        assert!(!absent.requires_recovery);
        assert!(!absent.has_recovery_code);
        assert!(!absent.has_passkey_prf);
        assert!(absent.recovery_methods.is_empty());

        let remote_only = WasmLabyrinthRecoveryPresence::from_signals(
            false,
            false,
            true,
            false,
            vec![
                "Passkey".to_string(),
                "code".to_string(),
                "code".to_string(),
                "  ".to_string(),
            ],
        );
        assert!(remote_only.archive_exists);
        assert!(remote_only.requires_recovery);
        assert!(remote_only.has_recovery_code);
        assert!(remote_only.has_passkey_prf);
        assert_eq!(remote_only.recovery_methods, vec!["code", "passkey"]);

        let already_local = WasmLabyrinthRecoveryPresence::from_signals(
            true,
            true,
            true,
            true,
            vec!["code".to_string()],
        );
        assert!(already_local.archive_exists);
        assert!(!already_local.requires_recovery);
    }

    #[test]
    fn extract_recovery_methods_parses_known_mechanisms_and_cursor() {
        let payload = serde_json::json!({
            "records": [
                { "uri": "at://did:plc:alice/blue.catbird.partridge.virtualDevice/1", "value": { "mechanism": "code" } },
                { "uri": "at://did:plc:alice/blue.catbird.partridge.virtualDevice/2", "value": { "mechanism": "PASSKEY" } },
                { "uri": "at://did:plc:alice/blue.catbird.partridge.virtualDevice/3", "value": { "mechanism": "unknown" } },
                { "uri": "at://did:plc:alice/blue.catbird.partridge.virtualDevice/4", "value": {} }
            ],
            "cursor": "next-page"
        });
        let (methods, cursor) =
            extract_recovery_methods_from_list_records(&serde_json::to_vec(&payload).unwrap());
        assert_eq!(methods, vec!["code", "passkey"]);
        assert_eq!(cursor.as_deref(), Some("next-page"));

        let (empty_methods, empty_cursor) = extract_recovery_methods_from_list_records(b"not-json");
        assert!(empty_methods.is_empty());
        assert!(empty_cursor.is_none());
    }
}

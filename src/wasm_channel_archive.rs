//! Browser WASM Wave 3 Partridge v2 `O(1)` Channel Archive Engine (`Tasks W3-1`, `W3-3`).
//!
//! Brings browser WASM into full cryptographic and behavioral parity with native
//! `catbird_mls::client::channel_archive` (`b530edae9ddb`) and `labyrinth::channel_archive`
//! (`7a626bfc0d91`):
//! - Deterministic zero-wall-clock era progression (`EraState::apply_commit_factors`),
//!   MLS-Exporter `eraRoot` + `eraReadSecret` + Mode B epoch ratchet + Mode A per-epoch keys
//! - `0xFF01` `ChannelEraAttestation` and bounded `0xFF03` `HistoryKeyringTransfer` strictly on
//!   `joinAdd`-only Welcomes (`D-2`/`O13`), never on sibling `add`/`replace` Welcomes
//! - Per-era owner Space shards (`at:space/<writerDid>/blue.catbird.partridge.conversation/<cid>-<gen>-<eraId>`)
//!   with Ed25519 read capability registration, deterministic `eraLink` publication for `shared`
//!   unlimited channels, and ZERO `blue.catbird.partridge.mek` records
//! - Deterministic `k=2` witness selection with 64-entry recent-joiner lookback
//! - `OwnerMailbox` `channelKeyring` coalesced flush + restore via `LabyrinthSession`
//! - 1-request Archive Indexer scrollback (`blue.catbird.partridge.getChannelArchivePage`) with
//!   full local `AEAD` + `I13` ES256 + `originalSenderAttestation` Ed25519 + `D-1` verification,
//!   deterministic `eraLink` walking, and transparent per-era owner Space shard fallback on any
//!   `seq` gap, tampered item, or Indexer outage
//! - Cross-language golden vector verifier (`verifyPartridgeV2GoldenVectors`) against
//!   `labyrinth/vectors/partridge_v2_channel_eras.json`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::signatures::Signer as _;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subtle::ConstantTimeEq as _;
use wasm_bindgen::prelude::*;

use catbird_mls::client::channel_archive::{
    build_get_channel_archive_page_query, build_put_channel_archive_batch_json,
    detect_scrollback_seq_gaps, parse_get_channel_archive_page_response,
    should_clear_shard_records_on_voluntary_leave, verify_and_open_channel_archive_item,
    verify_partridge_v2_golden_vectors_json, CachedChannelArchiveToken, ChannelArchiveFlushReport,
    ChannelArchiveIndexerConfig, ChannelEraStateDto, ChannelHistoryVisibilityDto,
    ChannelScrollbackPage, ChannelScrollbackSource, IndexedEraLinkWire, ParsedIndexedEraLink,
    VerifiedChannelArchiveMessage, AUTHORIZE_SPACE_SYNC_NSID, CHANNEL_ARCHIVE_DEFAULT_PAGE_LIMIT,
    CHANNEL_ARCHIVE_MAX_ERA_LINK_HOPS, CHANNEL_ARCHIVE_MAX_PAGE_LIMIT,
    CHANNEL_ARCHIVE_TOKEN_MAX_TTL_SECS, CHANNEL_ARCHIVE_TOKEN_REFRESH_MARGIN_MS,
    GET_CHANNEL_ARCHIVE_PAGE_NSID, GET_CHANNEL_ARCHIVE_TOKEN_NSID, PUT_CHANNEL_ARCHIVE_BATCH_NSID,
};
use catbird_mls::client::QueuedLabyrinthArchivePayload;
use catbird_mls::storage::driver_wasm::WasmSqlBackend;
use catbird_mls::storage::{KvWriteOverlay, OpenMlsKvProvider, OpenMlsKvStorage};
use catbird_mls::MLSError;
use labyrinth::channel_archive::{
    channel_epoch_exporter_context, channel_era_space_uri, derive_channel_epoch_mek_id,
    derive_channel_era_read_capability, derive_era_chain_key_0, derive_era_read_secret,
    era_root_exporter_context, open_era_link, seal_channel_message, seal_era_link,
    should_committer_request_era_roll, should_device_witness, should_publish_era_link,
    ChannelArchiveMode, ChannelBatchBuilder, ChannelEraAttestation, ChannelHistoryVisibility,
    ChannelKeyringEntry, ChannelKeyringFlushBuffer, CommitEraFactors, EpochArchiveKey,
    EraChainCursor, EraChainKey, EraKeyMaterial, EraLinkTarget, EraReadSecret, EraRoot, EraSecrets,
    EraState, HistoryKeyringTransfer, TransferredEraEntry, WitnessLookbackWindow,
    CHANNEL_WITNESS_LOOKBACK_ENTRIES, MLS_EXPORTER_LABEL_CHANNEL_EPOCH_V2,
    MLS_EXPORTER_LABEL_ERA_ROOT_V2, MLS_EXPORTER_SECRET_LEN,
};
use labyrinth::sign::TransportSigner;
use zeroize::Zeroizing;

use crate::sqlite_conn::SqliteConn;
use crate::wasm_client::{mls_to_js_err, now_ms, WasmMlsClient};
use crate::wasm_client_mutations::{
    build_commit_transition_envelope, stage_mls_commit_in_overlay, CommitEnvelopeParams,
    CommitStageContext, CommitTransitionSpec,
};
use crate::wasm_client_sync::send_bounded_http;
use crate::wasm_util::{random_array, require_uuid_v4 as uuid_v4, to_js_val};

const REGISTER_CAPABILITY_NSID: &str = "com.atproto.space.registerCapability";
const APPLY_WRITES_SPACE_NSID: &str = "com.atproto.space.applyWrites";
const LIST_SPACE_RECORDS_NSID: &str = "com.atproto.space.listRecords";

// ═══════════════════════════════════════════════════════════════════════════
// Pure Top-Level `#[wasm_bindgen]` Wave 3 Helpers
// ═══════════════════════════════════════════════════════════════════════════

/// Verify `labyrinth/vectors/partridge_v2_channel_eras.json` end-to-end inside browser WASM
/// (era progression, Mode A/B derivation, `eraLink` seal/open/walk, `0xFF01`/`0xFF03`,
/// `k=2` witness selection, and v6 channel archive `AEAD` + `I13` + `OSA` verification).
#[wasm_bindgen(js_name = verifyPartridgeV2GoldenVectors)]
pub fn verify_partridge_v2_golden_vectors_js(vectors_json: String) -> Result<JsValue, JsValue> {
    let report = verify_partridge_v2_golden_vectors_json(&vectors_json).map_err(mls_to_js_err)?;
    to_js_val(&report)
}

/// Voluntary leave MUST NOT call `clearRecords` on `channel` per-era owner shards (`Spec §7.2`,
/// `false` for `"channel"`, `true` for `"direct"` / `"group"`).
#[wasm_bindgen(js_name = shouldClearShardRecordsOnVoluntaryLeave)]
pub fn should_clear_shard_records_on_voluntary_leave_js(conversation_kind: String) -> bool {
    should_clear_shard_records_on_voluntary_leave(&conversation_kind)
}

// ═══════════════════════════════════════════════════════════════════════════
// OPFS SQLite Key Naming & Persisted State Records (Parity with Native)
// ═══════════════════════════════════════════════════════════════════════════

fn era_state_key(cid: &str, generation: u64) -> String {
    format!("channel_era_state:{cid}:{generation}")
}

fn keyring_state_key(cid: &str, generation: u64) -> String {
    format!("channel_keyring:{cid}:{generation}")
}

fn witness_lookback_state_key(cid: &str, generation: u64) -> String {
    format!("channel_witness_lookback:{cid}:{generation}")
}

fn channel_visibility_meta_key(cid: &str) -> String {
    format!("channel_history_visibility:{cid}")
}

fn indexer_config_meta_key(cid: &str) -> String {
    format!("channel_archive_indexer:{cid}")
}

fn known_writers_meta_key(cid: &str, generation: u64, era_id: u64) -> String {
    format!("channel_known_writers:{cid}:{generation}:{era_id}")
}

fn writer_space_endpoint_meta_key(writer_did: &str) -> String {
    format!("channel_writer_space_endpoint:{writer_did}")
}

fn archive_token_state_key(cid: &str, generation: u64, audience_did: &str) -> String {
    format!("channel_archive_token:{cid}:{generation}:{audience_did}")
}

fn decode_hex_32(hex_str: &str, field: &str) -> Result<[u8; 32], MLSError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| MLSError::Cryptography(format!("invalid hex in {field}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| MLSError::Cryptography(format!("{field} must be 32 bytes")))
}

fn derive_https_endpoint_from_did_web(did: &str) -> Option<String> {
    let host_part = did.strip_prefix("did:web:")?;
    let host = host_part.split('#').next().unwrap_or(host_part);
    if host.is_empty() {
        return None;
    }
    let decoded = host.replace("%3A", ":").replace("%3a", ":");
    let scheme = if decoded.starts_with("127.0.0.1") || decoded.starts_with("localhost") {
        "http"
    } else {
        "https"
    };
    Some(format!("{scheme}://{decoded}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedWriterSpaceEndpoint {
    endpoint: String,
    host_did: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PersistedChannelEraState {
    pub era_id: u64,
    pub opening_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opened_local_ms: Option<u64>,
    pub history_visibility: ChannelHistoryVisibilityDto,
    #[serde(default)]
    pub era_archive_unavailable: bool,
}

impl PersistedChannelEraState {
    fn era_state(&self) -> EraState {
        EraState {
            era_id: self.era_id,
            opening_epoch: self.opening_epoch,
        }
    }

    fn to_dto(
        &self,
        conversation_id: &str,
        generation: u64,
        keyring: &PersistedChannelKeyring,
    ) -> ChannelEraStateDto {
        ChannelEraStateDto {
            conversation_id: conversation_id.to_owned(),
            generation,
            era_id: self.era_id,
            opening_epoch: self.opening_epoch,
            history_visibility: self.history_visibility,
            known_era_count: keyring.eras.len() as u32,
            known_mode_a_epoch_count: keyring.mode_a_epochs.len() as u32,
            era_archive_unavailable: self.era_archive_unavailable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedEraKeyRecord {
    era_id: u64,
    opening_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    era_root_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_start_step: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_key_hex: Option<String>,
    era_read_secret_hex: String,
    opened_at: String,
    #[serde(default)]
    last_activity_local_ms: u64,
}

impl PersistedEraKeyRecord {
    fn era_state(&self) -> EraState {
        EraState {
            era_id: self.era_id,
            opening_epoch: self.opening_epoch,
        }
    }

    fn era_root(&self) -> Result<Option<EraRoot>, MLSError> {
        self.era_root_hex
            .as_deref()
            .map(|h| decode_hex_32(h, "eraRoot").map(EraRoot::from_bytes))
            .transpose()
    }

    fn era_read_secret(&self) -> Result<EraReadSecret, MLSError> {
        Ok(EraReadSecret::from_bytes(decode_hex_32(
            &self.era_read_secret_hex,
            "eraReadSecret",
        )?))
    }

    fn chain_cursor(&self) -> Result<Option<EraChainCursor>, MLSError> {
        if let Some(root) = self.era_root()? {
            let ck0 = derive_era_chain_key_0(&root);
            return EraChainCursor::new(self.era_state(), 0, ck0)
                .map(Some)
                .map_err(|e| MLSError::Cryptography(format!("era chain cursor: {e}")));
        }
        if let (Some(step), Some(ck_hex)) = (self.chain_start_step, self.chain_key_hex.as_deref()) {
            let ck = EraChainKey::from_bytes(decode_hex_32(ck_hex, "chainKey")?);
            return EraChainCursor::new(self.era_state(), step, ck)
                .map(Some)
                .map_err(|e| MLSError::Cryptography(format!("era chain cursor: {e}")));
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedModeAEpochKey {
    era_id: u64,
    opening_epoch: u64,
    epoch: u64,
    epoch_archive_key_hex: String,
    era_read_secret_hex: String,
    opened_at: String,
}

impl PersistedModeAEpochKey {
    fn epoch_archive_key(&self) -> Result<EpochArchiveKey, MLSError> {
        Ok(EpochArchiveKey::from_bytes(decode_hex_32(
            &self.epoch_archive_key_hex,
            "epochArchiveKey",
        )?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedEraLink {
    era_id: u64,
    opening_epoch: u64,
    ciphertext_b64: String,
    #[serde(default)]
    published_to_shard: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedPendingKeyringItem {
    is_mode_a: bool,
    generation: u64,
    era_id: u64,
    opening_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    era_root_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_start_step: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chain_key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch_archive_key_hex: Option<String>,
    era_read_secret_hex: String,
    opened_at: String,
}

impl PersistedPendingKeyringItem {
    fn from_entry(entry: &ChannelKeyringEntry) -> Self {
        match entry {
            ChannelKeyringEntry::Era {
                generation,
                era_id,
                opening_epoch,
                key_material,
                era_read_secret,
                opened_at,
            } => {
                let (era_root_hex, chain_start_step, chain_key_hex) = match key_material {
                    EraKeyMaterial::EraRoot { era_root } => {
                        (Some(hex::encode(era_root.as_bytes())), None, None)
                    }
                    EraKeyMaterial::ChainKey {
                        start_step,
                        chain_key,
                    } => (
                        None,
                        Some(*start_step),
                        Some(hex::encode(chain_key.as_bytes())),
                    ),
                };
                Self {
                    is_mode_a: false,
                    generation: *generation,
                    era_id: *era_id,
                    opening_epoch: *opening_epoch,
                    epoch: None,
                    era_root_hex,
                    chain_start_step,
                    chain_key_hex,
                    epoch_archive_key_hex: None,
                    era_read_secret_hex: hex::encode(era_read_secret.as_bytes()),
                    opened_at: opened_at.clone(),
                }
            }
            ChannelKeyringEntry::Epoch {
                generation,
                era_id,
                opening_epoch,
                epoch,
                epoch_archive_key,
                era_read_secret,
                opened_at,
            } => Self {
                is_mode_a: true,
                generation: *generation,
                era_id: *era_id,
                opening_epoch: *opening_epoch,
                epoch: Some(*epoch),
                era_root_hex: None,
                chain_start_step: None,
                chain_key_hex: None,
                epoch_archive_key_hex: Some(hex::encode(epoch_archive_key.as_bytes())),
                era_read_secret_hex: hex::encode(era_read_secret.as_bytes()),
                opened_at: opened_at.clone(),
            },
        }
    }

    fn to_entry(&self) -> Result<ChannelKeyringEntry, MLSError> {
        let era_read_secret = EraReadSecret::from_bytes(decode_hex_32(
            &self.era_read_secret_hex,
            "pending.eraReadSecret",
        )?);
        if self.is_mode_a {
            let epoch = self
                .epoch
                .ok_or_else(|| MLSError::Cryptography("pending Mode A missing epoch".into()))?;
            let epoch_archive_key = EpochArchiveKey::from_bytes(decode_hex_32(
                self.epoch_archive_key_hex.as_deref().unwrap_or_default(),
                "pending.epochArchiveKey",
            )?);
            Ok(ChannelKeyringEntry::Epoch {
                generation: self.generation,
                era_id: self.era_id,
                opening_epoch: self.opening_epoch,
                epoch,
                epoch_archive_key,
                era_read_secret,
                opened_at: self.opened_at.clone(),
            })
        } else {
            let key_material = if let Some(ref root_hex) = self.era_root_hex {
                EraKeyMaterial::EraRoot {
                    era_root: EraRoot::from_bytes(decode_hex_32(root_hex, "pending.eraRoot")?),
                }
            } else if let (Some(step), Some(ref ck_hex)) =
                (self.chain_start_step, &self.chain_key_hex)
            {
                EraKeyMaterial::ChainKey {
                    start_step: step,
                    chain_key: EraChainKey::from_bytes(decode_hex_32(ck_hex, "pending.chainKey")?),
                }
            } else {
                return Err(MLSError::Cryptography(
                    "pending Mode B missing key material".into(),
                ));
            };
            Ok(ChannelKeyringEntry::Era {
                generation: self.generation,
                era_id: self.era_id,
                opening_epoch: self.opening_epoch,
                key_material,
                era_read_secret,
                opened_at: self.opened_at.clone(),
            })
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedChannelKeyring {
    #[serde(default)]
    eras: BTreeMap<u64, PersistedEraKeyRecord>,
    #[serde(default)]
    mode_a_epochs: BTreeMap<u64, PersistedModeAEpochKey>,
    #[serde(default)]
    era_links: BTreeMap<u64, PersistedEraLink>,
    #[serde(default)]
    registered_cap_eras: BTreeSet<u64>,
    #[serde(default)]
    pending_keyring_entries: Vec<PersistedPendingKeyringItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_pending_keyring_at_ms: Option<u64>,
    #[serde(default)]
    epoch_to_era: BTreeMap<u64, u64>,
}

/// `eraLink` ciphertexts offered for each `(generation, era)`.
///
/// Links are deterministic, so honest writers publish identical bytes. Every distinct
/// ciphertext is kept and the one most writers published is tried first.
#[derive(Debug, Default)]
struct EraLinkCandidates {
    by_era: BTreeMap<(u64, u64), Vec<(Vec<u8>, usize)>>,
}

impl EraLinkCandidates {
    /// Add one source's link for an era. Call at most once per writer for the same era.
    fn add(&mut self, generation: u64, era_id: u64, ciphertext: Vec<u8>) {
        let candidates = self.by_era.entry((generation, era_id)).or_default();
        match candidates
            .iter_mut()
            .find(|(known, _)| *known == ciphertext)
        {
            Some((_, support)) => *support = support.saturating_add(1),
            None => candidates.push((ciphertext, 1)),
        }
    }

    fn is_empty(&self) -> bool {
        self.by_era.is_empty()
    }

    /// Candidates for one era, most supported first and otherwise in the order added.
    fn for_era(&self, generation: u64, era_id: u64) -> Vec<&[u8]> {
        let mut candidates: Vec<&(Vec<u8>, usize)> = self
            .by_era
            .get(&(generation, era_id))
            .into_iter()
            .flatten()
            .collect();
        candidates.sort_by_key(|(_, support)| std::cmp::Reverse(*support));
        candidates
            .into_iter()
            .map(|(ciphertext, _)| ciphertext.as_slice())
            .collect()
    }
}

impl PersistedChannelKeyring {
    fn record_era_root(
        &mut self,
        generation: u64,
        era: EraState,
        era_root: &EraRoot,
        opened_at: String,
        local_now_ms: u64,
        queue_for_mailbox: bool,
    ) {
        let secrets = EraSecrets::from_era_root(era, era_root.clone());
        // Gaining a root for an era this device already followed must not forget how recently
        // that era was active here.
        let last_activity_local_ms = self.eras.get(&era.era_id).map_or(local_now_ms, |known| {
            known.last_activity_local_ms.max(local_now_ms)
        });
        let record = PersistedEraKeyRecord {
            era_id: era.era_id,
            opening_epoch: era.opening_epoch,
            era_root_hex: Some(hex::encode(era_root.as_bytes())),
            chain_start_step: None,
            chain_key_hex: None,
            era_read_secret_hex: hex::encode(secrets.era_read_secret().as_bytes()),
            opened_at: opened_at.clone(),
            last_activity_local_ms,
        };
        self.eras.insert(era.era_id, record);
        self.epoch_to_era.insert(era.opening_epoch, era.era_id);
        if queue_for_mailbox {
            let entry = ChannelKeyringEntry::Era {
                generation,
                era_id: era.era_id,
                opening_epoch: era.opening_epoch,
                key_material: EraKeyMaterial::EraRoot {
                    era_root: era_root.clone(),
                },
                era_read_secret: secrets.era_read_secret().clone(),
                opened_at,
            };
            self.push_pending_entry(&entry, local_now_ms);
        }
    }

    /// The latest moment `era_id` can have been active: an era ends when the next one opens.
    /// `None` when no newer era with a readable `opened_at` is known.
    fn era_activity_bound_ms(&self, era_id: u64) -> Option<u64> {
        let (_, next) = self.eras.range(era_id.checked_add(1)?..).next()?;
        labyrinth::records::ms_from_datetime(&next.opened_at).ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn record_mode_a_epoch(
        &mut self,
        generation: u64,
        era: EraState,
        epoch: u64,
        epoch_archive_key: &EpochArchiveKey,
        era_read_secret: &EraReadSecret,
        opened_at: String,
        local_now_ms: u64,
        queue_for_mailbox: bool,
    ) {
        self.mode_a_epochs.insert(
            epoch,
            PersistedModeAEpochKey {
                era_id: era.era_id,
                opening_epoch: era.opening_epoch,
                epoch,
                epoch_archive_key_hex: hex::encode(epoch_archive_key.as_bytes()),
                era_read_secret_hex: hex::encode(era_read_secret.as_bytes()),
                opened_at: opened_at.clone(),
            },
        );
        self.epoch_to_era.insert(epoch, era.era_id);
        if let Some(era_rec) = self.eras.get_mut(&era.era_id) {
            era_rec.last_activity_local_ms = era_rec.last_activity_local_ms.max(local_now_ms);
        } else {
            self.eras.insert(
                era.era_id,
                PersistedEraKeyRecord {
                    era_id: era.era_id,
                    opening_epoch: era.opening_epoch,
                    era_root_hex: None,
                    chain_start_step: None,
                    chain_key_hex: None,
                    era_read_secret_hex: hex::encode(era_read_secret.as_bytes()),
                    opened_at: opened_at.clone(),
                    last_activity_local_ms: local_now_ms,
                },
            );
        }
        if queue_for_mailbox {
            let entry = ChannelKeyringEntry::Epoch {
                generation,
                era_id: era.era_id,
                opening_epoch: era.opening_epoch,
                epoch,
                epoch_archive_key: epoch_archive_key.clone(),
                era_read_secret: era_read_secret.clone(),
                opened_at,
            };
            self.push_pending_entry(&entry, local_now_ms);
        }
    }

    fn push_pending_entry(&mut self, entry: &ChannelKeyringEntry, now_ms: u64) {
        if self.first_pending_keyring_at_ms.is_none() {
            self.first_pending_keyring_at_ms = Some(now_ms);
        }
        self.pending_keyring_entries
            .push(PersistedPendingKeyringItem::from_entry(entry));
    }

    fn to_flush_buffer(&self) -> Result<ChannelKeyringFlushBuffer, MLSError> {
        let mut buf = ChannelKeyringFlushBuffer::new();
        let ts = self.first_pending_keyring_at_ms.unwrap_or(0);
        for item in &self.pending_keyring_entries {
            buf.push(item.to_entry()?, ts);
        }
        Ok(buf)
    }

    fn overwrite_flush_buffer(&mut self, buf: &ChannelKeyringFlushBuffer, now_ms: u64) {
        if buf.is_empty() {
            self.pending_keyring_entries.clear();
            self.first_pending_keyring_at_ms = None;
        } else {
            self.pending_keyring_entries = buf
                .pending_entries()
                .iter()
                .map(PersistedPendingKeyringItem::from_entry)
                .collect();
            if self.first_pending_keyring_at_ms.is_none() {
                self.first_pending_keyring_at_ms = Some(now_ms);
            }
        }
    }

    fn resolve_era_for_epoch_strict(
        &self,
        epoch: u64,
        current_state: Option<&PersistedChannelEraState>,
    ) -> Option<u64> {
        if let Some(&era_id) = self.epoch_to_era.get(&epoch) {
            return self.eras.contains_key(&era_id).then_some(era_id);
        }
        if let Some(st) = current_state {
            if epoch >= st.opening_epoch {
                // Fail closed: never fall back to an older era when the active era's root is missing.
                return self.eras.contains_key(&st.era_id).then_some(st.era_id);
            }
        }
        // Only map an uncached epoch into `[era_k.opening_epoch, era_{k+1}.opening_epoch)`
        // when the immediately succeeding era is present so a missing newer era never causes
        // fallback to an older era key.
        let eras_sorted: Vec<&PersistedEraKeyRecord> = self.eras.values().collect();
        for win in eras_sorted.windows(2) {
            let cur = win[0];
            let next = win[1];
            if cur.opening_epoch <= epoch
                && epoch < next.opening_epoch
                && next.era_id == cur.era_id.saturating_add(1)
            {
                return Some(cur.era_id);
            }
        }
        None
    }

    fn epoch_archive_key(
        &self,
        mode: ChannelArchiveMode,
        era_id_hint: Option<u64>,
        epoch: u64,
    ) -> Result<(u64, EpochArchiveKey), MLSError> {
        self.epoch_archive_key_strict(mode, era_id_hint, epoch, None)
    }

    fn epoch_archive_key_strict(
        &self,
        mode: ChannelArchiveMode,
        era_id_hint: Option<u64>,
        epoch: u64,
        current_state: Option<&PersistedChannelEraState>,
    ) -> Result<(u64, EpochArchiveKey), MLSError> {
        match mode {
            ChannelArchiveMode::FromJoin => {
                let rec = self.mode_a_epochs.get(&epoch).ok_or_else(|| {
                    MLSError::Cryptography(format!(
                        "Mode A channel keyring missing epochArchiveKey for epoch {epoch}"
                    ))
                })?;
                if let Some(hint) = era_id_hint {
                    if rec.era_id != hint {
                        return Err(MLSError::Cryptography(format!(
                            "Mode A epoch {epoch} belongs to era {} != requested era {hint}",
                            rec.era_id
                        )));
                    }
                }
                Ok((rec.era_id, rec.epoch_archive_key()?))
            }
            ChannelArchiveMode::Shared => {
                let era_id = era_id_hint
                    .or_else(|| self.resolve_era_for_epoch_strict(epoch, current_state))
                    .ok_or_else(|| {
                        MLSError::Cryptography(format!(
                            "Mode B channel keyring has no era covering epoch {epoch}"
                        ))
                    })?;
                let rec = self.eras.get(&era_id).ok_or_else(|| {
                    MLSError::Cryptography(format!("Mode B channel keyring missing era {era_id}"))
                })?;
                let cursor = rec.chain_cursor()?.ok_or_else(|| {
                    MLSError::Cryptography(format!(
                        "Mode B era {era_id} holds no eraRoot or chainKey cursor"
                    ))
                })?;
                let key = cursor.epoch_archive_key_for_epoch(epoch).map_err(|e| {
                    MLSError::Cryptography(format!(
                        "derive Mode B epochArchiveKey(era={era_id}, epoch={epoch}): {e}"
                    ))
                })?;
                Ok((era_id, key))
            }
        }
    }

    fn era_read_secret(&self, era_id: u64) -> Result<Option<EraReadSecret>, MLSError> {
        self.eras
            .get(&era_id)
            .map(PersistedEraKeyRecord::era_read_secret)
            .transpose()
    }

    fn build_0xff01_attestation(
        &self,
        era: EraState,
        mode: ChannelArchiveMode,
        join_epoch: u64,
    ) -> Result<ChannelEraAttestation, MLSError> {
        let rec = self.eras.get(&era.era_id).ok_or_else(|| {
            MLSError::Cryptography(format!(
                "cannot build 0xFF01 attestation: missing era {} secrets",
                era.era_id
            ))
        })?;
        let era_read_secret = rec.era_read_secret()?;
        let chain_key_at_join_epoch = match mode {
            ChannelArchiveMode::FromJoin => None,
            ChannelArchiveMode::Shared => {
                let cursor = rec.chain_cursor()?.ok_or_else(|| {
                    MLSError::Cryptography(format!(
                        "cannot build Mode B 0xFF01 attestation: era {} has no chain cursor",
                        era.era_id
                    ))
                })?;
                Some(cursor.chain_key_for_epoch(join_epoch).map_err(|e| {
                    MLSError::Cryptography(format!("0xFF01 chainKey({join_epoch}): {e}"))
                })?)
            }
        };
        let att = ChannelEraAttestation {
            era_id: era.era_id,
            opening_epoch: era.opening_epoch,
            era_read_secret,
            chain_key_at_join_epoch,
        };
        att.validate_for_join(mode, join_epoch)
            .map_err(|e| MLSError::Cryptography(format!("validate 0xFF01: {e}")))?;
        Ok(att)
    }

    fn build_0xff03_transfer(
        &self,
        visibility: ChannelHistoryVisibility,
        generation: u64,
        current_era: EraState,
        local_now_ms: u64,
    ) -> Result<Option<HistoryKeyringTransfer>, MLSError> {
        match visibility {
            ChannelHistoryVisibility::FromJoin => Ok(None),
            ChannelHistoryVisibility::SharedUnlimited => {
                let mut entries = Vec::new();
                for rec in self.eras.values() {
                    if let Some(root) = rec.era_root()? {
                        entries.push(TransferredEraEntry {
                            generation,
                            era_id: rec.era_id,
                            opening_epoch: rec.opening_epoch,
                            era_root: root,
                            last_activity_ms: rec.last_activity_local_ms,
                        });
                    }
                }
                if entries.is_empty() {
                    return Ok(None);
                }
                let transfer =
                    HistoryKeyringTransfer::from_eras_bounded(entries, generation, current_era)
                        .map_err(|e| MLSError::Cryptography(format!("0xFF03 bounded: {e}")))?;
                Ok(Some(transfer))
            }
            ChannelHistoryVisibility::SharedRollingDays { rolling_days } => {
                let window_ms = u64::from(rolling_days.max(1)).saturating_mul(86_400_000);
                let cutoff_ms = local_now_ms.saturating_sub(window_ms);
                let mut entries = Vec::new();
                for rec in self.eras.values() {
                    if let Some(root) = rec.era_root()? {
                        entries.push(TransferredEraEntry {
                            generation,
                            era_id: rec.era_id,
                            opening_epoch: rec.opening_epoch,
                            era_root: root,
                            last_activity_ms: rec.last_activity_local_ms,
                        });
                    }
                }
                if entries.is_empty() {
                    return Ok(None);
                }
                let transfer = HistoryKeyringTransfer::from_rolling_window(
                    entries,
                    cutoff_ms,
                    generation,
                    current_era,
                )
                .map_err(|e| MLSError::Cryptography(format!("0xFF03 rolling: {e}")))?;
                Ok(Some(transfer))
            }
        }
    }

    /// Walk `eraLink` candidates back from every known `eraRoot` and record each older
    /// `eraRoot` they recover, newest era first. A link that does not open under the era it
    /// claims to extend is skipped, so one writer's bad link cannot hide the others' history.
    ///
    /// Returns the recovered roots so a caller can persist exactly what it decrypted with.
    fn walk_and_ingest_era_links(
        &mut self,
        cid: &str,
        generation: u64,
        links: &EraLinkCandidates,
        local_now_ms: u64,
    ) -> Result<Vec<(EraState, EraRoot)>, MLSError> {
        let mut recovered = Vec::new();
        let mut remaining: BTreeSet<u64> = self.eras.keys().copied().collect();
        // Links only ever point to an older era, so one newest-to-oldest pass visits them all.
        while let Some(era_id) = remaining.pop_last() {
            if recovered.len() >= CHANNEL_ARCHIVE_MAX_ERA_LINK_HOPS {
                break;
            }
            let Some((era, root, successor_opened_ms)) =
                self.eras.get(&era_id).and_then(|record| {
                    Some((
                        record.era_state(),
                        record.era_root().ok().flatten()?,
                        labyrinth::records::ms_from_datetime(&record.opened_at)
                            .unwrap_or(0)
                            .min(local_now_ms),
                    ))
                })
            else {
                continue;
            };
            for ciphertext in links.for_era(generation, era_id) {
                let Ok(target) = open_era_link(cid, generation, era_id, &root, ciphertext) else {
                    continue;
                };
                if target.prev_generation != generation
                    || target.prev_era_id >= era_id
                    || target.prev_opening_epoch >= era.opening_epoch
                {
                    continue;
                }
                let known_root = self
                    .eras
                    .get(&target.prev_era_id)
                    .and_then(|record| record.era_root().ok().flatten());
                if let Some(known) = known_root {
                    if known.as_bytes() == target.prev_era_root.as_bytes() {
                        break;
                    }
                    continue;
                }
                let previous = EraState {
                    era_id: target.prev_era_id,
                    opening_epoch: target.prev_opening_epoch,
                };
                self.record_era_root(
                    generation,
                    previous,
                    &target.prev_era_root,
                    // The older era closed when this one opened. Its own opening time is not
                    // in the link, so that closing time stands in for both.
                    labyrinth::records::datetime_from_ms(successor_opened_ms),
                    successor_opened_ms,
                    true,
                );
                remaining.insert(target.prev_era_id);
                recovered.push((previous, target.prev_era_root.clone()));
                break;
            }
        }
        Ok(recovered)
    }

    fn merge_from_mailbox_entries(
        &mut self,
        generation: u64,
        entries: &[ChannelKeyringEntry],
        local_now_ms: u64,
    ) -> Result<u32, MLSError> {
        let mut merged_count = 0u32;
        // A restored era was last active in the past, not now: stamping it with the restore
        // time would put expired eras back inside a rolling history window, and this device
        // would then hand their keys to new members.
        let recorded_ms = |opened_at: &str| {
            labyrinth::records::ms_from_datetime(opened_at)
                .unwrap_or(0)
                .min(local_now_ms)
        };
        let mut restored_eras: BTreeSet<u64> = BTreeSet::new();
        for entry in entries {
            if entry.generation() != generation {
                continue;
            }
            match entry {
                ChannelKeyringEntry::Era {
                    era_id,
                    opening_epoch,
                    key_material,
                    era_read_secret,
                    opened_at,
                    ..
                } => {
                    let existing_has_root = self
                        .eras
                        .get(era_id)
                        .and_then(|r| r.era_root_hex.as_ref())
                        .is_some();
                    match key_material {
                        EraKeyMaterial::EraRoot { era_root } => {
                            if !existing_has_root {
                                self.record_era_root(
                                    generation,
                                    EraState {
                                        era_id: *era_id,
                                        opening_epoch: *opening_epoch,
                                    },
                                    era_root,
                                    opened_at.clone(),
                                    recorded_ms(opened_at),
                                    false,
                                );
                                restored_eras.insert(*era_id);
                                merged_count = merged_count.saturating_add(1);
                            }
                        }
                        EraKeyMaterial::ChainKey {
                            start_step,
                            chain_key,
                        } => {
                            if !existing_has_root {
                                let replace = match self.eras.get(era_id) {
                                    None => true,
                                    Some(prev) => prev
                                        .chain_start_step
                                        .is_none_or(|prev_s| *start_step < prev_s),
                                };
                                if replace {
                                    self.eras.insert(
                                        *era_id,
                                        PersistedEraKeyRecord {
                                            era_id: *era_id,
                                            opening_epoch: *opening_epoch,
                                            era_root_hex: None,
                                            chain_start_step: Some(*start_step),
                                            chain_key_hex: Some(hex::encode(chain_key.as_bytes())),
                                            era_read_secret_hex: hex::encode(
                                                era_read_secret.as_bytes(),
                                            ),
                                            opened_at: opened_at.clone(),
                                            last_activity_local_ms: self
                                                .eras
                                                .get(era_id)
                                                .map_or(0, |prev| prev.last_activity_local_ms)
                                                .max(recorded_ms(opened_at)),
                                        },
                                    );
                                    restored_eras.insert(*era_id);
                                    self.epoch_to_era
                                        .insert(opening_epoch + start_step, *era_id);
                                    merged_count = merged_count.saturating_add(1);
                                }
                            }
                        }
                    }
                }
                ChannelKeyringEntry::Epoch {
                    era_id,
                    opening_epoch,
                    epoch,
                    epoch_archive_key,
                    era_read_secret,
                    opened_at,
                    ..
                } => {
                    if !self.mode_a_epochs.contains_key(epoch) {
                        self.record_mode_a_epoch(
                            generation,
                            EraState {
                                era_id: *era_id,
                                opening_epoch: *opening_epoch,
                            },
                            *epoch,
                            epoch_archive_key,
                            era_read_secret,
                            opened_at.clone(),
                            recorded_ms(opened_at),
                            false,
                        );
                        restored_eras.insert(*era_id);
                        merged_count = merged_count.saturating_add(1);
                    }
                }
            }
        }
        for era_id in restored_eras {
            let bound = self.era_activity_bound_ms(era_id).unwrap_or(0);
            if let Some(record) = self.eras.get_mut(&era_id) {
                record.last_activity_local_ms =
                    record.last_activity_local_ms.max(bound.min(local_now_ms));
            }
        }
        Ok(merged_count)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedWitnessLookback {
    entries: Vec<(u64, String)>,
    observed_from_channel_start: bool,
}

impl PersistedWitnessLookback {
    fn should_witness(
        &self,
        local_did: &str,
        cid: &str,
        seq: u64,
        sender_did: &str,
    ) -> Result<bool, MLSError> {
        let preceding: Vec<&str> = self
            .entries
            .iter()
            .filter(|(s, _)| *s < seq)
            .map(|(_, d)| d.as_str())
            .collect();
        should_device_witness(
            local_did,
            cid,
            seq,
            sender_did,
            &WitnessLookbackWindow {
                preceding_app_senders: &preceding,
                observed_from_channel_start: self.observed_from_channel_start,
            },
        )
        .map_err(|e| MLSError::Cryptography(format!("should_device_witness: {e}")))
    }

    fn record_entry(&mut self, seq: u64, sender_did: &str) {
        if seq == 0 {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|(s, _)| *s == seq) {
            self.entries[pos].1 = sender_did.to_owned();
            return;
        }
        self.entries.push((seq, sender_did.to_owned()));
        self.entries.sort_by_key(|(s, _)| *s);
        if self.entries.len() > CHANNEL_WITNESS_LOOKBACK_ENTRIES {
            let excess = self.entries.len() - CHANNEL_WITNESS_LOOKBACK_ENTRIES;
            self.entries.drain(0..excess);
        }
    }
}

struct WasmChannelTransportSigner<'a> {
    signer: &'a SignatureKeyPair,
    pk: [u8; 32],
}

impl<'a> WasmChannelTransportSigner<'a> {
    fn new(signer: &'a SignatureKeyPair) -> Result<Self, MLSError> {
        let pk: [u8; 32] = signer
            .public()
            .try_into()
            .map_err(|_| MLSError::Cryptography("channel signer pubkey must be 32 bytes".into()))?;
        Ok(Self { signer, pk })
    }
}

impl TransportSigner for WasmChannelTransportSigner<'_> {
    fn transport_public_key(&self) -> [u8; 32] {
        self.pk
    }

    fn sign_transport(&self, message: &[u8]) -> [u8; 64] {
        self.signer
            .sign(message)
            .expect("Ed25519 signing cannot fail")
            .try_into()
            .expect("Ed25519 signature is 64 bytes")
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Pure SQLite + OpenMLS Helpers (usable inside `write_tx` / `backend`)
// ═══════════════════════════════════════════════════════════════════════════

fn export_era_root_from_group<P: OpenMlsProvider>(
    group: &MlsGroup,
    provider: &P,
    cid: &str,
    generation: u64,
    era: EraState,
) -> Result<EraRoot, MLSError> {
    let ctx = era_root_exporter_context(cid, generation, era)
        .map_err(|e| MLSError::Cryptography(format!("eraRoot exporter context: {e}")))?;
    let exported = group
        .export_secret(
            provider.crypto(),
            MLS_EXPORTER_LABEL_ERA_ROOT_V2,
            &ctx,
            MLS_EXPORTER_SECRET_LEN,
        )
        .map_err(|e| MLSError::Cryptography(format!("MLS-Exporter eraRoot: {e:?}")))?;
    let arr: [u8; 32] = exported
        .as_slice()
        .try_into()
        .map_err(|_| MLSError::Cryptography("eraRoot export not 32 bytes".into()))?;
    Ok(EraRoot::from_bytes(arr))
}

fn export_mode_a_epoch_key_from_group<P: OpenMlsProvider>(
    group: &MlsGroup,
    provider: &P,
    cid: &str,
    generation: u64,
    epoch: u64,
) -> Result<EpochArchiveKey, MLSError> {
    let ctx = channel_epoch_exporter_context(cid, generation, epoch)
        .map_err(|e| MLSError::Cryptography(format!("modeA exporter context: {e}")))?;
    let exported = group
        .export_secret(
            provider.crypto(),
            MLS_EXPORTER_LABEL_CHANNEL_EPOCH_V2,
            &ctx,
            MLS_EXPORTER_SECRET_LEN,
        )
        .map_err(|e| MLSError::Cryptography(format!("MLS-Exporter modeA epochKey: {e:?}")))?;
    let arr: [u8; 32] = exported
        .as_slice()
        .try_into()
        .map_err(|_| MLSError::Cryptography("modeA epochKey export not 32 bytes".into()))?;
    Ok(EpochArchiveKey::from_bytes(arr))
}

fn load_era_state(
    backend: &SqliteConn,
    cid: &str,
    generation: u64,
) -> Result<Option<PersistedChannelEraState>, MLSError> {
    let Some(raw) = backend.get_labyrinth_state(&era_state_key(cid, generation))? else {
        return Ok(None);
    };
    let state: PersistedChannelEraState = serde_json::from_slice(&raw)
        .map_err(|e| MLSError::Internal(format!("decode channel era state: {e}")))?;
    Ok(Some(state))
}

fn save_era_state(
    backend: &SqliteConn,
    cid: &str,
    generation: u64,
    state: &PersistedChannelEraState,
    now_ms_val: i64,
) -> Result<(), MLSError> {
    let bytes = serde_json::to_vec(state)
        .map_err(|e| MLSError::Internal(format!("encode channel era state: {e}")))?;
    backend.put_labyrinth_state(&era_state_key(cid, generation), &bytes, now_ms_val)
}

fn load_keyring(
    backend: &SqliteConn,
    cid: &str,
    generation: u64,
) -> Result<PersistedChannelKeyring, MLSError> {
    let Some(raw) = backend.get_labyrinth_state(&keyring_state_key(cid, generation))? else {
        return Ok(PersistedChannelKeyring::default());
    };
    serde_json::from_slice(&raw)
        .map_err(|e| MLSError::Internal(format!("decode channel keyring: {e}")))
}

fn save_keyring(
    backend: &SqliteConn,
    cid: &str,
    generation: u64,
    keyring: &PersistedChannelKeyring,
    now_ms_val: i64,
) -> Result<(), MLSError> {
    let bytes = serde_json::to_vec(keyring)
        .map_err(|e| MLSError::Internal(format!("encode channel keyring: {e}")))?;
    backend.put_labyrinth_state(&keyring_state_key(cid, generation), &bytes, now_ms_val)
}

fn load_witness_lookback(
    backend: &SqliteConn,
    cid: &str,
    generation: u64,
) -> Result<PersistedWitnessLookback, MLSError> {
    let Some(raw) = backend.get_labyrinth_state(&witness_lookback_state_key(cid, generation))?
    else {
        return Ok(PersistedWitnessLookback::default());
    };
    serde_json::from_slice(&raw)
        .map_err(|e| MLSError::Internal(format!("decode channel witness lookback: {e}")))
}

fn save_witness_lookback(
    backend: &SqliteConn,
    cid: &str,
    generation: u64,
    lookback: &PersistedWitnessLookback,
    now_ms_val: i64,
) -> Result<(), MLSError> {
    let bytes = serde_json::to_vec(lookback)
        .map_err(|e| MLSError::Internal(format!("encode channel witness lookback: {e}")))?;
    backend.put_labyrinth_state(
        &witness_lookback_state_key(cid, generation),
        &bytes,
        now_ms_val,
    )
}

fn record_known_writer_backend(
    backend: &SqliteConn,
    cid: &str,
    generation: u64,
    era_id: u64,
    writer_did: &str,
    now_ms_val: i64,
) -> Result<(), MLSError> {
    if writer_did.trim().is_empty() {
        return Ok(());
    }
    let key = known_writers_meta_key(cid, generation, era_id);
    let mut set: BTreeSet<String> = backend
        .get_account_meta(&key)?
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    if set.insert(writer_did.trim().to_owned()) {
        backend.put_account_meta(&key, &serde_json::to_string(&set)?, now_ms_val)?;
    }
    Ok(())
}

/// Pick a channel's history visibility: the one just authenticated, then the signed binding this
/// device stored, then the local setting.
fn choose_channel_visibility(
    authenticated: Option<ChannelHistoryVisibilityDto>,
    stored_binding: Option<catbird_mls::metadata::WorkspaceBinding>,
    local_meta: Option<String>,
) -> ChannelHistoryVisibilityDto {
    authenticated
        .or_else(|| {
            stored_binding
                .as_ref()
                .map(ChannelHistoryVisibilityDto::from_binding)
        })
        .or_else(|| local_meta.and_then(|raw| serde_json::from_str(&raw).ok()))
        // Fail closed: missing visibility must never default to unlimited Shared history.
        .unwrap_or(ChannelHistoryVisibilityDto::FromJoin)
}

fn resolve_visibility_for_channel(
    backend: &SqliteConn,
    cid: &str,
    authenticated: Option<ChannelHistoryVisibilityDto>,
) -> Result<ChannelHistoryVisibilityDto, MLSError> {
    let stored_binding = backend
        .get_group_metadata(cid)?
        .map(|row| catbird_mls::client::chat_wire::group_metadata_v1_from_row(&row))
        .and_then(|meta| meta.workspace_binding);
    let local_meta = backend.get_account_meta(&channel_visibility_meta_key(cid))?;
    Ok(choose_channel_visibility(
        authenticated,
        stored_binding,
        local_meta,
    ))
}

/// Initialize Partridge v2 genesis era (`era_id = 0, opening_epoch = 0`) when creating a channel.
#[allow(clippy::too_many_arguments)]
pub(crate) fn init_channel_genesis_era_tx<P: OpenMlsProvider>(
    tx: &SqliteConn,
    group: &MlsGroup,
    provider: &P,
    cid: &str,
    generation: u64,
    authenticated: Option<ChannelHistoryVisibilityDto>,
    own_did: &str,
    now_ms_val: i64,
) -> Result<(), MLSError> {
    let now_u64 = now_ms_val.max(0) as u64;
    let opened_at = labyrinth::records::datetime_from_ms(now_u64);
    let visibility_dto = resolve_visibility_for_channel(tx, cid, authenticated)?;
    let mode = visibility_dto.to_labyrinth().archive_mode();
    let era = EraState {
        era_id: 0,
        opening_epoch: group.epoch().as_u64(),
    };
    let era_root = export_era_root_from_group(group, provider, cid, generation, era)?;
    let read_secret = derive_era_read_secret(&era_root);
    let mut keyring = load_keyring(tx, cid, generation)?;
    keyring.record_era_root(
        generation,
        era,
        &era_root,
        opened_at.clone(),
        now_u64,
        mode == ChannelArchiveMode::Shared,
    );
    if mode == ChannelArchiveMode::FromJoin {
        let ep = group.epoch().as_u64();
        let epoch_key = export_mode_a_epoch_key_from_group(group, provider, cid, generation, ep)?;
        keyring.record_mode_a_epoch(
            generation,
            era,
            ep,
            &epoch_key,
            &read_secret,
            opened_at,
            now_u64,
            true,
        );
    }
    let state = PersistedChannelEraState {
        era_id: era.era_id,
        opening_epoch: era.opening_epoch,
        opened_local_ms: Some(now_u64),
        history_visibility: visibility_dto,
        era_archive_unavailable: false,
    };
    save_era_state(tx, cid, generation, &state, now_ms_val)?;
    save_keyring(tx, cid, generation, &keyring, now_ms_val)?;
    save_witness_lookback(
        tx,
        cid,
        generation,
        &PersistedWitnessLookback {
            entries: Vec::new(),
            observed_from_channel_start: true,
        },
        now_ms_val,
    )?;
    record_known_writer_backend(tx, cid, generation, 0, own_did, now_ms_val)?;
    Ok(())
}

/// Deterministic zero-wall-clock era progression on a channel MLS Commit (`Spec §7.1`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_channel_commit_era_tx<P: OpenMlsProvider>(
    tx: &SqliteConn,
    group: &MlsGroup,
    provider: &P,
    cid: &str,
    generation: u64,
    factors: &CommitEraFactors,
    own_did: &str,
    now_ms_val: i64,
) -> Result<(EraState, bool), MLSError> {
    let next_epoch = group.epoch().as_u64();
    let now_u64 = now_ms_val.max(0) as u64;
    let opened_at = labyrinth::records::datetime_from_ms(now_u64);
    let mut state = match load_era_state(tx, cid, generation)? {
        Some(existing) => existing,
        None => PersistedChannelEraState {
            era_id: 0,
            opening_epoch: 0,
            opened_local_ms: Some(now_u64),
            history_visibility: resolve_visibility_for_channel(tx, cid, None)?,
            era_archive_unavailable: false,
        },
    };
    let prev_era = state.era_state();
    let (next_era, did_roll) = prev_era
        .apply_commit_factors(factors, next_epoch)
        .map_err(|e| MLSError::Cryptography(format!("EraState::apply_commit_factors: {e}")))?;

    let mut keyring = load_keyring(tx, cid, generation)?;
    let visibility = state.history_visibility.to_labyrinth();
    let mode = visibility.archive_mode();

    if did_roll {
        let prev_root = keyring
            .eras
            .get(&prev_era.era_id)
            .and_then(|r| r.era_root().ok().flatten());
        let new_root = export_era_root_from_group(group, provider, cid, generation, next_era)?;
        let new_read_secret = derive_era_read_secret(&new_root);

        state.era_id = next_era.era_id;
        state.opening_epoch = next_era.opening_epoch;
        state.opened_local_ms = Some(now_u64);
        state.era_archive_unavailable = false;

        keyring.record_era_root(
            generation,
            next_era,
            &new_root,
            opened_at.clone(),
            now_u64,
            mode == ChannelArchiveMode::Shared,
        );
        if mode == ChannelArchiveMode::FromJoin {
            let epoch_key =
                export_mode_a_epoch_key_from_group(group, provider, cid, generation, next_epoch)?;
            keyring.record_mode_a_epoch(
                generation,
                next_era,
                next_epoch,
                &epoch_key,
                &new_read_secret,
                opened_at,
                now_u64,
                true,
            );
        } else if should_publish_era_link(visibility) {
            if let Some(prev_era_root) = prev_root {
                let ct = seal_era_link(
                    cid,
                    generation,
                    next_era.era_id,
                    &new_root,
                    &EraLinkTarget {
                        prev_generation: generation,
                        prev_era_id: prev_era.era_id,
                        prev_opening_epoch: prev_era.opening_epoch,
                        prev_era_root,
                    },
                )
                .map_err(|e| MLSError::Cryptography(format!("seal_era_link: {e}")))?;
                keyring.era_links.insert(
                    next_era.era_id,
                    PersistedEraLink {
                        era_id: next_era.era_id,
                        opening_epoch: next_era.opening_epoch,
                        ciphertext_b64: STANDARD.encode(&ct),
                        published_to_shard: false,
                    },
                );
            }
        }
        record_known_writer_backend(tx, cid, generation, next_era.era_id, own_did, now_ms_val)?;
    } else {
        keyring.epoch_to_era.insert(next_epoch, next_era.era_id);
        if let Some(era_rec) = keyring.eras.get_mut(&next_era.era_id) {
            era_rec.last_activity_local_ms = era_rec.last_activity_local_ms.max(now_u64);
        }
        if mode == ChannelArchiveMode::FromJoin {
            let era_read_secret = keyring.era_read_secret(next_era.era_id)?.ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "Mode A missing eraReadSecret for era {}",
                    next_era.era_id
                ))
            })?;
            let epoch_key =
                export_mode_a_epoch_key_from_group(group, provider, cid, generation, next_epoch)?;
            keyring.record_mode_a_epoch(
                generation,
                next_era,
                next_epoch,
                &epoch_key,
                &era_read_secret,
                opened_at,
                now_u64,
                true,
            );
        }
    }

    save_era_state(tx, cid, generation, &state, now_ms_val)?;
    save_keyring(tx, cid, generation, &keyring, now_ms_val)?;
    Ok((next_era, did_roll))
}

/// Build `0xFF01` `ChannelEraAttestation` and optional bounded `0xFF03` `HistoryKeyringTransfer`
/// for a `channel` recovery Welcome landing at `next_epoch` (strictly enforcing `D-2`/`O13`!).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_channel_welcome_extensions_backend(
    backend: &SqliteConn,
    cid: &str,
    generation: u64,
    next_epoch: u64,
    has_join_add: bool,
    has_sibling_add_or_replace: bool,
    local_now_ms: u64,
) -> Result<(ChannelEraAttestation, Option<Vec<u8>>), MLSError> {
    // Without the current era a joiner would record era 0 and could never read or write the
    // channel's archive, so a device that cannot attest it leaves the join to one that can.
    let Some(state) = load_era_state(backend, cid, generation)? else {
        return Err(MLSError::InvalidState(format!(
            "channel {cid} generation {generation} has no archive era on this device; \
             another member's device must add the joiner"
        )));
    };
    let keyring = load_keyring(backend, cid, generation)?;
    let era = state.era_state();
    let visibility = state.history_visibility.to_labyrinth();
    let mode = visibility.archive_mode();
    let ff01 = keyring.build_0xff01_attestation(era, mode, next_epoch)?;

    let ff03_bytes = if has_join_add && !has_sibling_add_or_replace {
        HistoryKeyringTransfer::ensure_allowed_for_welcome_batch(
            has_join_add,
            has_sibling_add_or_replace,
        )
        .map_err(|e| MLSError::Cryptography(format!("D-2/O13 0xFF03 guard: {e}")))?;
        if let Some(transfer) =
            keyring.build_0xff03_transfer(visibility, generation, era, local_now_ms)?
        {
            Some(
                transfer
                    .encode_cbor()
                    .map_err(|e| MLSError::Cryptography(format!("0xFF03 encode_cbor: {e}")))?,
            )
        } else {
            None
        }
    } else {
        None
    };
    Ok((ff01, ff03_bytes))
}

/// Ingest `0xFF01` `ChannelEraAttestation` and optional `0xFF03` `HistoryKeyringTransfer` from a
/// verified `channel` Welcome into OPFS SQLite, strictly enforcing `D-2`/`O13`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ingest_channel_welcome_archive_state_tx<P: OpenMlsProvider>(
    tx: &SqliteConn,
    group: &MlsGroup,
    provider: &P,
    cid: &str,
    generation: u64,
    transition_seq: i64,
    authenticated: Option<ChannelHistoryVisibilityDto>,
    has_join_add: bool,
    has_sibling_add_or_replace: bool,
    ff01_era: Option<&ChannelEraAttestation>,
    ff03_bytes: Option<&[u8]>,
    own_did: &str,
    now_ms_val: i64,
) -> Result<(), MLSError> {
    if ff03_bytes.is_some() {
        HistoryKeyringTransfer::ensure_allowed_for_welcome_batch(
            has_join_add,
            has_sibling_add_or_replace,
        )
        .map_err(|_| {
            MLSError::Cryptography(
                "O13/D-2: 0xFF03 history_keyring_transfer forbidden on non-joinAdd or mixed sibling Welcome"
                    .into(),
            )
        })?;
    }

    let join_epoch = group.epoch().as_u64();
    let now_u64 = now_ms_val.max(0) as u64;
    let opened_at = labyrinth::records::datetime_from_ms(now_u64);
    let visibility_dto = resolve_visibility_for_channel(tx, cid, authenticated)?;
    let visibility = visibility_dto.to_labyrinth();
    let mode = visibility.archive_mode();

    if mode == ChannelArchiveMode::FromJoin && ff03_bytes.is_some() {
        return Err(MLSError::Cryptography(
            "O13: 0xFF03 history_keyring_transfer forbidden on fromJoin channel".into(),
        ));
    }

    let era = if let Some(att) = ff01_era {
        att.validate_for_join(mode, join_epoch)
            .map_err(|e| MLSError::Cryptography(format!("0xFF01 channelEra invalid: {e}")))?;
        att.era_state()
    } else {
        EraState {
            era_id: 0,
            opening_epoch: 0,
        }
    };

    let mut keyring = load_keyring(tx, cid, generation)?;

    if let Some(raw_ff03) = ff03_bytes {
        let transfer = HistoryKeyringTransfer::decode_cbor(raw_ff03)
            .map_err(|e| MLSError::Cryptography(format!("0xFF03 decode_cbor: {e}")))?;
        let newest = transfer
            .eras
            .first()
            .ok_or_else(|| MLSError::Cryptography("0xFF03 transfer empty".into()))?;
        if newest.generation != generation || newest.era_state() != era {
            return Err(MLSError::Cryptography(
                "0xFF03 newest era does not match 0xFF01 current era".into(),
            ));
        }
        if let Some(att) = ff01_era {
            let derived_read_secret = derive_era_read_secret(&newest.era_root);
            if derived_read_secret != att.era_read_secret {
                return Err(MLSError::Cryptography(
                    "0xFF03 current eraRoot disagrees with 0xFF01 eraReadSecret".into(),
                ));
            }
        }
        // Oldest first: an era opened when the one before it was last active, which is a
        // better opening time than the end of the era itself.
        let mut entries: Vec<_> = transfer
            .eras
            .iter()
            .filter(|entry| entry.generation == generation)
            .collect();
        entries.sort_by_key(|entry| entry.era_id);
        let mut previous_closed_ms: Option<u64> = None;
        for entry in entries {
            // Clamp the transferred activity time so a malicious sender cannot extend an
            // expired era's rolling window.
            let clamped_ms = entry.last_activity_ms.min(now_u64);
            let opened_ms = previous_closed_ms.map_or(clamped_ms, |ms| ms.min(clamped_ms));
            previous_closed_ms = Some(clamped_ms);
            // A device that joins again may already hold these eras. The current one was
            // checked against 0xFF01 above; nothing vouches for an older root in the
            // transfer, so it never replaces one this device already has.
            let already_held = entry.era_id != era.era_id
                && keyring
                    .eras
                    .get(&entry.era_id)
                    .is_some_and(|known| known.era_root_hex.is_some());
            if already_held {
                continue;
            }
            keyring.record_era_root(
                generation,
                entry.era_state(),
                &entry.era_root,
                labyrinth::records::datetime_from_ms(opened_ms),
                clamped_ms,
                true,
            );
        }
    } else if join_epoch == era.opening_epoch {
        let root = export_era_root_from_group(group, provider, cid, generation, era)?;
        keyring.record_era_root(
            generation,
            era,
            &root,
            opened_at.clone(),
            now_u64,
            mode == ChannelArchiveMode::Shared,
        );
    } else if let Some(att) = ff01_era {
        let step = era
            .step_for_epoch(join_epoch)
            .map_err(|e| MLSError::Cryptography(format!("join step: {e}")))?;
        if let std::collections::btree_map::Entry::Vacant(e) = keyring.eras.entry(era.era_id) {
            e.insert(PersistedEraKeyRecord {
                era_id: era.era_id,
                opening_epoch: era.opening_epoch,
                era_root_hex: None,
                chain_start_step: att.chain_key_at_join_epoch.as_ref().map(|_| step),
                chain_key_hex: att
                    .chain_key_at_join_epoch
                    .as_ref()
                    .map(|ck| hex::encode(ck.as_bytes())),
                era_read_secret_hex: hex::encode(att.era_read_secret.as_bytes()),
                opened_at: opened_at.clone(),
                last_activity_local_ms: now_u64,
            });
            if let Some(ref ck) = att.chain_key_at_join_epoch {
                let entry = ChannelKeyringEntry::Era {
                    generation,
                    era_id: era.era_id,
                    opening_epoch: era.opening_epoch,
                    key_material: EraKeyMaterial::ChainKey {
                        start_step: step,
                        chain_key: ck.clone(),
                    },
                    era_read_secret: att.era_read_secret.clone(),
                    opened_at: opened_at.clone(),
                };
                keyring.push_pending_entry(&entry, now_u64);
            }
        }
    }

    keyring.epoch_to_era.insert(join_epoch, era.era_id);
    if mode == ChannelArchiveMode::FromJoin {
        let era_read_secret = ff01_era
            .map(|a| a.era_read_secret.clone())
            .or_else(|| keyring.era_read_secret(era.era_id).ok().flatten())
            .unwrap_or_else(|| {
                let r = export_era_root_from_group(group, provider, cid, generation, era)
                    .unwrap_or_else(|_| EraRoot::from_bytes([0u8; 32]));
                derive_era_read_secret(&r)
            });
        let epoch_key =
            export_mode_a_epoch_key_from_group(group, provider, cid, generation, join_epoch)?;
        keyring.record_mode_a_epoch(
            generation,
            era,
            join_epoch,
            &epoch_key,
            &era_read_secret,
            opened_at,
            now_u64,
            true,
        );
    }

    let state = PersistedChannelEraState {
        era_id: era.era_id,
        opening_epoch: era.opening_epoch,
        opened_local_ms: Some(now_u64),
        history_visibility: visibility_dto,
        era_archive_unavailable: false,
    };
    save_era_state(tx, cid, generation, &state, now_ms_val)?;
    save_keyring(tx, cid, generation, &keyring, now_ms_val)?;

    let lookback = PersistedWitnessLookback {
        entries: Vec::new(),
        observed_from_channel_start: transition_seq <= 1,
    };
    save_witness_lookback(tx, cid, generation, &lookback, now_ms_val)?;
    // Seed known writers from the active group leaves for the shard fallback.
    record_known_writer_backend(tx, cid, generation, era.era_id, own_did, now_ms_val)?;
    for member in group.members() {
        let did = std::str::from_utf8(member.credential.serialized_content())
            .ok()
            .and_then(|identity| identity.split('#').next())
            .filter(|did| did.starts_with("did:"));
        if let Some(did) = did {
            record_known_writer_backend(tx, cid, generation, era.era_id, did, now_ms_val)?;
        }
    }
    Ok(())
}

/// Update the 64-entry witness lookback window on an observed channel application message and
/// return `true` iff this device is selected as one of the `k = 2` deterministic witnesses.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_channel_witness_observation_and_select_tx(
    tx: &SqliteConn,
    cid: &str,
    generation: u64,
    seq: u64,
    sender_did: &str,
    own_did: &str,
    now_ms_val: i64,
) -> Result<bool, MLSError> {
    let mut lookback = load_witness_lookback(tx, cid, generation)?;
    let selected = lookback.should_witness(own_did, cid, seq, sender_did)?;
    lookback.record_entry(seq, sender_did);
    save_witness_lookback(tx, cid, generation, &lookback, now_ms_val)?;
    if let Some(state) = load_era_state(tx, cid, generation)? {
        record_known_writer_backend(tx, cid, generation, state.era_id, sender_did, now_ms_val)?;
    }
    Ok(selected)
}

/// Check committer advisory threshold (`30d` or `4,096` epochs) for setting explicit `eraRoll: true`.
#[allow(dead_code)]
pub(crate) fn committer_advisory_era_roll_backend(
    backend: &SqliteConn,
    cid: &str,
    generation: u64,
    current_epoch: u64,
    local_now_ms: i64,
) -> Result<bool, MLSError> {
    let Some(state) = load_era_state(backend, cid, generation)? else {
        return Ok(false);
    };
    Ok(should_committer_request_era_roll(
        state.era_state(),
        current_epoch,
        state.opened_local_ms,
        local_now_ms.max(0) as u64,
    ))
}

/// The frame nonce, exact committed frame bytes and receipt of a queued row. The receipt names
/// the generation the message was sent in, which can be older than the channel's current one.
fn parse_queued_channel_receipt(
    payload: &QueuedLabyrinthArchivePayload,
) -> Result<([u8; 32], Vec<u8>, labyrinth::message::ArchivedReceipt), MLSError> {
    let nonce_b64 = payload
        .frame_nonce_b64
        .as_deref()
        .ok_or_else(|| MLSError::Cryptography("channel archive item missing frame_nonce".into()))?;
    let nonce_bytes = STANDARD
        .decode(nonce_b64)
        .map_err(|e| MLSError::Cryptography(format!("invalid frame_nonce b64: {e}")))?;
    let frame_nonce: [u8; 32] = nonce_bytes
        .try_into()
        .map_err(|_| MLSError::Cryptography("frame_nonce must be 32 bytes".into()))?;
    let receipt_raw = payload.sequencer_receipt_json.as_deref().ok_or_else(|| {
        MLSError::Cryptography("channel archive item missing sequencer_receipt".into())
    })?;
    let mut stored: catbird_mls::client::chat_wire::StoredArchivedReceipt =
        serde_json::from_str(receipt_raw).map_err(|e| {
            MLSError::Cryptography(format!("invalid StoredArchivedReceipt JSON: {e}"))
        })?;
    if stored.original_sender_attestation.is_none() {
        if let Some(osa_raw) = payload.original_sender_attestation_json.as_deref() {
            stored.original_sender_attestation = serde_json::from_str(osa_raw).ok();
        }
    }
    let archived = stored.to_labyrinth_archived()?;
    // Ensure `frame_bytes` matches the exact committed Labyrinth frame JSON.
    let frame_bytes = payload.labyrinth_frame_json.as_bytes().to_vec();
    Ok((frame_nonce, frame_bytes, archived))
}

const PUT_RECORD_SPACE_NSID: &str = "com.atproto.space.putRecord";
const FLUSH_PAGE_ROWS: usize = 256;
const MAX_SHARD_LIST_PAGES: usize = 100;

/// One writer's shard, with the credential that reads it.
struct ShardListing<'a> {
    endpoint: &'a str,
    host_did: &'a str,
    writer_did: &'a str,
    space_uri: &'a str,
    cred_sk: &'a atproto_spaces::kem::P256SecretKey,
    cred_jwt: &'a str,
}

fn ephemeral_credential_key() -> Result<atproto_spaces::kem::P256SecretKey, MLSError> {
    for _ in 0..8 {
        let bytes = Zeroizing::new(random_array::<32>()?);
        if let Ok(key) = atproto_spaces::kem::P256SecretKey::from_slice(bytes.as_slice()) {
            return Ok(key);
        }
    }
    Err(MLSError::Internal(
        "ephemeral P-256 key generation failed".into(),
    ))
}

fn did_service_endpoint<'a>(doc: &'a Value, did: &str, fragment: &str) -> Option<&'a str> {
    let absolute = format!("{did}{fragment}");
    doc["service"].as_array()?.iter().find(|s| {
        s["id"]
            .as_str()
            .is_some_and(|id| id == fragment || id == absolute)
    })?["serviceEndpoint"]
        .as_str()
}

/// The host that serves `writer_did`'s Space shards and its `did:web` identity, read from the
/// writer's DID document. Only a plain `https` origin is accepted, because the request carries
/// a read capability for the channel's era.
fn writer_space_endpoint_from_did_document(
    writer_did: &str,
    document: &[u8],
) -> Result<(String, String), MLSError> {
    let doc: Value = serde_json::from_slice(document)
        .map_err(|e| MLSError::Cryptography(format!("writer DID document: {e}")))?;
    if doc["id"].as_str() != Some(writer_did) {
        return Err(MLSError::Cryptography(
            "writer DID document names another account".into(),
        ));
    }
    let raw = did_service_endpoint(&doc, writer_did, "#atproto_spaces")
        .or_else(|| did_service_endpoint(&doc, writer_did, "#atproto_pds"))
        .ok_or_else(|| {
            MLSError::InvalidState(format!("{writer_did} names no Space or PDS host"))
        })?;
    let url = url::Url::parse(raw)
        .map_err(|e| MLSError::InvalidState(format!("{writer_did} Space host: {e}")))?;
    let is_plain_origin = url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path() == "/";
    let host = url.host_str().filter(|_| is_plain_origin).ok_or_else(|| {
        MLSError::InvalidState(format!(
            "{writer_did} Space host is not a plain https origin"
        ))
    })?;
    Ok((
        url.as_str().trim_end_matches('/').to_owned(),
        format!("did:web:{host}"),
    ))
}

/// The archive state one generation of a channel is flushed under. A row is always archived
/// under the generation its own receipt names, so rows queued before a group reset still land
/// in the shard of the era that covers them.
struct FlushGeneration {
    state: PersistedChannelEraState,
    keyring: PersistedChannelKeyring,
    registered_cap_eras: BTreeSet<u64>,
    published_link_eras: BTreeSet<u64>,
}

impl FlushGeneration {
    fn load(tx: &SqliteConn, cid: &str, generation: u64, now_ms: u64) -> Result<Self, MLSError> {
        let state = match load_era_state(tx, cid, generation)? {
            Some(state) => state,
            None => PersistedChannelEraState {
                era_id: 0,
                opening_epoch: 0,
                opened_local_ms: Some(now_ms),
                history_visibility: resolve_visibility_for_channel(tx, cid, None)?,
                era_archive_unavailable: false,
            },
        };
        Ok(Self {
            state,
            keyring: load_keyring(tx, cid, generation)?,
            registered_cap_eras: BTreeSet::new(),
            published_link_eras: BTreeSet::new(),
        })
    }

    fn visibility(&self) -> ChannelHistoryVisibility {
        self.state.history_visibility.to_labyrinth()
    }
}

/// Record what a flush made durable. Only incremental facts are merged into the latest
/// keyring, so an era roll that landed during the HTTP calls is never overwritten.
fn save_flush_progress(
    tx: &SqliteConn,
    cid: &str,
    generations: &BTreeMap<u64, FlushGeneration>,
    now_ms: i64,
) -> Result<(), MLSError> {
    for (generation, flushed) in generations {
        if flushed.registered_cap_eras.is_empty() && flushed.published_link_eras.is_empty() {
            continue;
        }
        let mut current = load_keyring(tx, cid, *generation)?;
        current
            .registered_cap_eras
            .extend(flushed.registered_cap_eras.iter().copied());
        for era_id in &flushed.published_link_eras {
            if let Some(link) = current.era_links.get_mut(era_id) {
                link.published_to_shard = true;
            }
        }
        save_keyring(tx, cid, *generation, &current, now_ms)?;
    }
    Ok(())
}

/// What one writer's per-era shard returned. Messages stay usable when only the eraLink
/// listing failed; `era_link_error` then says why the links may be incomplete.
struct ChannelEraShardRead {
    items: Vec<labyrinth::message::SealedMessage>,
    era_links: Vec<ParsedIndexedEraLink>,
    era_link_error: Option<MLSError>,
}

/// When the sequencer issued this item's receipt. A verified item always has one.
fn item_issued_at_ms(item: &labyrinth::message::SealedMessage) -> i64 {
    item.sequencer_receipt
        .as_ref()
        .map_or(i64::MAX, |r| r.signed.payload.issued_at_ms)
}

/// Whether the sender's account deletion covers this archived message. An unreadable marker
/// hides everything from that sender.
fn hidden_by_account_deletion(
    tx: &SqliteConn,
    cid: &str,
    msg: &VerifiedChannelArchiveMessage,
    issued_at_ms: i64,
) -> Result<bool, MLSError> {
    use catbird_mls::client::{chat_wire, deletion_authority::AppliedAccountDeletion};
    let Some(raw) =
        tx.get_labyrinth_state(&chat_wire::account_deletion_key(cid, &msg.sender_did))?
    else {
        return Ok(false);
    };
    let seq = i64::try_from(msg.seq).unwrap_or(i64::MAX);
    Ok(AppliedAccountDeletion::decode(&raw).is_none_or(|marker| {
        marker.covers(seq, Some(issued_at_ms))
            || marker.self_deleted_device_post_entry(seq, &msg.sender_device_id)
    }))
}

// ═══════════════════════════════════════════════════════════════════════════
// Internal `WasmMlsClient` Wave 3 Implementations
// ═══════════════════════════════════════════════════════════════════════════

impl WasmMlsClient {
    async fn archive_http(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<crate::wasm_client_sync::BoundedHttpOutput, MLSError> {
        send_bounded_http(
            request,
            crate::security_policy::MAX_PUBLIC_API_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|message| MLSError::Transport {
            status: None,
            retryable: true,
            message,
        })
    }

    /// POST to this account's own Space host, signed in as the account when that host is its PDS.
    async fn own_space_post(
        &self,
        own_endpoint: &str,
        nsid: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>), MLSError> {
        if own_endpoint.trim_end_matches('/') == self.pds_base().trim_end_matches('/') {
            let (session_token, _) = self.require_live_session()?;
            return self
                .pds_post_json(&session_token, &format!("/xrpc/{nsid}"), body)
                .await
                .map_err(|err| match err {
                    MLSError::Internal(message) => MLSError::Transport {
                        status: None,
                        retryable: true,
                        message,
                    },
                    other => other,
                });
        }
        let out = self
            .archive_http(
                self.http
                    .post(format!("{own_endpoint}/xrpc/{nsid}"))
                    .header("content-type", "application/json")
                    .body(body),
            )
            .await?;
        Ok((out.status, out.body))
    }

    async fn resolve_writer_space_endpoint(
        &self,
        writer_did: &str,
    ) -> Result<(String, String), MLSError> {
        let stored = self
            .require_db_mls()?
            .backend()
            .get_account_meta(&writer_space_endpoint_meta_key(writer_did))?;
        if let Some(parsed) =
            stored.and_then(|raw| serde_json::from_str::<PersistedWriterSpaceEndpoint>(&raw).ok())
        {
            return Ok((parsed.endpoint, parsed.host_did));
        }
        if writer_did == self.account_did {
            let endpoint = self.pds_base().trim_end_matches('/').to_owned();
            let host_did = url::Url::parse(&endpoint)
                .ok()
                .and_then(|u| u.host_str().map(|h| format!("did:web:{h}")))
                .unwrap_or_else(|| writer_did.to_owned());
            return Ok((endpoint, host_did));
        }
        let (session_token, _) = self.require_live_session()?;
        let document = self
            .resolve_did_document(&session_token, writer_did)
            .await?
            .ok_or_else(|| {
                MLSError::InvalidState(format!("no DID document found for {writer_did}"))
            })?;
        writer_space_endpoint_from_did_document(writer_did, &document)
    }

    fn resolve_indexer_endpoint_and_did(
        &self,
        cid: &str,
    ) -> Result<Option<(String, String)>, MLSError> {
        let cfg = self.get_channel_archive_indexer_config_impl(cid)?;
        let Some(did) = cfg.archive_indexer_did else {
            return Ok(None);
        };
        let endpoint = match cfg.archive_indexer_endpoint {
            Some(ep) => ep,
            None => derive_https_endpoint_from_did_web(&did).ok_or_else(|| {
                MLSError::InvalidState(format!(
                    "cannot derive Archive Indexer endpoint for non-did:web `{did}`"
                ))
            })?,
        };
        Ok(Some((did, endpoint)))
    }

    fn next_channel_batch_tid(&self, first_seq: u64) -> String {
        let rand_bytes = random_array::<8>().unwrap_or([0u8; 8]);
        let suffix = hex::encode(&rand_bytes[..4]);
        format!("{first_seq:016x}-{suffix}")
    }

    pub(crate) fn get_channel_era_state_impl(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelEraStateDto, MLSError> {
        let cid = conversation_id.trim();
        let backend = self.require_db_mls()?.backend();
        let convo = backend
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::group_not_found(cid))?;
        let generation = convo.generation.max(0) as u64;
        let state = load_era_state(backend, cid, generation)?.unwrap_or(PersistedChannelEraState {
            era_id: 0,
            opening_epoch: 0,
            opened_local_ms: None,
            history_visibility: resolve_visibility_for_channel(backend, cid, None)?,
            era_archive_unavailable: false,
        });
        let keyring = load_keyring(backend, cid, generation)?;
        Ok(state.to_dto(cid, generation, &keyring))
    }

    pub(crate) fn set_channel_history_visibility_impl(
        &self,
        conversation_id: &str,
        visibility: ChannelHistoryVisibilityDto,
    ) -> Result<(), MLSError> {
        let cid = conversation_id.trim();
        let ts = now_ms();
        let vis_json = serde_json::to_string(&visibility)?;
        self.require_db_mls()?.write_tx(|tx| {
            let fixed = tx
                .get_group_metadata(cid)?
                .map(|row| catbird_mls::client::chat_wire::group_metadata_v1_from_row(&row))
                .and_then(|meta| meta.workspace_binding)
                .map(|binding| ChannelHistoryVisibilityDto::from_binding(&binding));
            if fixed.is_some_and(|fixed| fixed != visibility) {
                return Err(MLSError::InvalidState(format!(
                    "channel {cid} history visibility is fixed when the channel is created"
                )));
            }
            tx.put_account_meta(&channel_visibility_meta_key(cid), &vis_json, ts)?;
            if let Some(convo) = tx.get_conversation(cid)? {
                let generation = convo.generation.max(0) as u64;
                let mut state =
                    load_era_state(tx, cid, generation)?.unwrap_or(PersistedChannelEraState {
                        era_id: 0,
                        opening_epoch: 0,
                        opened_local_ms: Some(ts.max(0) as u64),
                        history_visibility: visibility,
                        era_archive_unavailable: false,
                    });
                state.history_visibility = visibility;
                save_era_state(tx, cid, generation, &state, ts)?;
            }
            Ok(())
        })
    }

    pub(crate) fn get_channel_history_visibility_impl(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelHistoryVisibilityDto, MLSError> {
        let cid = conversation_id.trim();
        let backend = self.require_db_mls()?.backend();
        if let Some(convo) = backend.get_conversation(cid)? {
            let generation = convo.generation.max(0) as u64;
            if let Some(state) = load_era_state(backend, cid, generation)? {
                return Ok(state.history_visibility);
            }
        }
        resolve_visibility_for_channel(backend, cid, None)
    }

    pub(crate) fn set_channel_archive_indexer_config_impl(
        &self,
        conversation_id: &str,
        archive_indexer_did: Option<String>,
        archive_indexer_endpoint: Option<String>,
    ) -> Result<(), MLSError> {
        let cid = conversation_id.trim();
        let ts = now_ms();
        let cfg = ChannelArchiveIndexerConfig {
            archive_indexer_did: archive_indexer_did
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            archive_indexer_endpoint: archive_indexer_endpoint
                .map(|s| s.trim().trim_end_matches('/').to_owned())
                .filter(|s| !s.is_empty()),
        };
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &indexer_config_meta_key(cid),
                &serde_json::to_string(&cfg)?,
                ts,
            )
        })
    }

    pub(crate) fn get_channel_archive_indexer_config_impl(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelArchiveIndexerConfig, MLSError> {
        let cid = conversation_id.trim();
        let backend = self.require_db_mls()?.backend();
        Ok(backend
            .get_account_meta(&indexer_config_meta_key(cid))?
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default())
    }

    pub(crate) fn set_channel_writer_space_endpoint_impl(
        &self,
        writer_did: &str,
        endpoint: &str,
        host_did: &str,
    ) -> Result<(), MLSError> {
        let ts = now_ms();
        let entry = PersistedWriterSpaceEndpoint {
            endpoint: endpoint.trim().trim_end_matches('/').to_owned(),
            host_did: host_did.trim().to_owned(),
        };
        self.require_db_mls()?.write_tx(|tx| {
            tx.put_account_meta(
                &writer_space_endpoint_meta_key(writer_did.trim()),
                &serde_json::to_string(&entry)?,
                ts,
            )
        })
    }

    pub(crate) fn record_channel_known_writer_impl(
        &self,
        conversation_id: &str,
        generation: u64,
        era_id: u64,
        writer_did: &str,
    ) -> Result<(), MLSError> {
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            record_known_writer_backend(
                tx,
                conversation_id.trim(),
                generation,
                era_id,
                writer_did.trim(),
                ts,
            )
        })
    }

    pub(crate) fn list_channel_known_writers_impl(
        &self,
        conversation_id: &str,
        generation: u64,
        era_id: u64,
    ) -> Result<Vec<String>, MLSError> {
        let cid = conversation_id.trim();
        let backend = self.require_db_mls()?.backend();
        let mut set: BTreeSet<String> = backend
            .get_account_meta(&known_writers_meta_key(cid, generation, era_id))?
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        if let Ok(Some(roster)) = crate::wasm_client_sync::stored_roster(backend, cid) {
            if let Some(obj) = roster.as_object() {
                for (did, row) in obj {
                    if row["status"].as_str() == Some("active") {
                        set.insert(did.clone());
                    }
                }
            }
        }
        set.insert(self.account_did.clone());
        Ok(set.into_iter().collect())
    }

    pub(crate) fn verify_channel_era_cross_check_mek_id_impl(
        &self,
        conversation_id: &str,
        epoch: u64,
        observed_mek_id: &[u8; 12],
    ) -> Result<bool, MLSError> {
        let cid = conversation_id.trim();
        let ts = now_ms();
        self.require_db_mls()?.write_tx(|tx| {
            let convo = tx
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let generation = convo.generation.max(0) as u64;
            let mut state = load_era_state(tx, cid, generation)?.ok_or_else(|| {
                MLSError::InvalidState("channel era state missing for cross-check".into())
            })?;
            let keyring = load_keyring(tx, cid, generation)?;
            let mode = state.history_visibility.to_labyrinth().archive_mode();
            let (_, key) = keyring.epoch_archive_key(mode, Some(state.era_id), epoch)?;
            let expected_mek_id = derive_channel_epoch_mek_id(&key, cid, generation, epoch)
                .map_err(|e| MLSError::Cryptography(format!("derive mekId: {e}")))?;
            let matches = expected_mek_id.ct_eq(observed_mek_id).unwrap_u8() == 1;
            if !matches {
                state.era_archive_unavailable = true;
                save_era_state(tx, cid, generation, &state, ts)?;
            }
            Ok(matches)
        })
    }

    /// Author an explicit signed `eraRoll: true` self-update Commit on a `channel` (`Spec §7.1`),
    /// advancing `eraId` by 1 in lockstep and self-healing any `era_archive_unavailable` state.
    pub(crate) async fn request_channel_era_roll_impl(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelEraStateDto, MLSError> {
        self.require_personal_session_for_mls_ops()?;
        let convo_uuid = uuid_v4(conversation_id, "conversationId")?;
        let cid = convo_uuid.hyphenated().to_string();
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let db = self.require_db_mls()?;

        let (convo, prior) = {
            let backend = db.backend();
            let convo = backend
                .get_conversation(&cid)?
                .ok_or_else(|| MLSError::group_not_found(&cid))?;
            let prior = self.load_or_build_conversation_coords(&cid)?;
            (convo, prior)
        };
        let prior_gen = prior["generation"].as_i64().unwrap_or(convo.generation);
        let prior_sv = prior["stateVersion"].as_i64().unwrap_or(0);
        let prior_epoch = prior["epoch"].as_u64().unwrap_or(convo.epoch.max(0) as u64);
        let prior_gch = catbird_mls::client::chat_wire::json_bytes(&prior["groupContextHash"])?;
        let prior_ctag = catbird_mls::client::chat_wire::json_bytes(&prior["confirmationTag"])?;

        let transition_uuid = uuid::Uuid::new_v4();
        let transition_id = transition_uuid.to_string();
        let now_secs_u64 = (now_ms().max(0) as u64) / 1_000;

        let (body, kv_batch, next_coords, carried_snap) = {
            let backend = db.backend();
            let overlay = KvWriteOverlay::new(backend.clone());
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(&overlay))?;
            let mut group =
                MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                    .map_err(|e| MLSError::Internal(format!("load group: {e:?}")))?
                    .ok_or_else(|| MLSError::group_not_found(&cid))?;
            let stage_ctx = CommitStageContext {
                conversation_id: &cid,
                convo_uuid: &convo_uuid,
                group_id: &convo.group_id,
                transition_uuid: &transition_uuid,
                prior_gen,
                prior_sv,
                prior_epoch,
                prior_gch: &prior_gch,
                prior_ctag: &prior_ctag,
            };
            let staged =
                stage_mls_commit_in_overlay(backend, &mut group, &provider, &stage_ctx, |g, p| {
                    let bundle = g
                        .commit_builder()
                        .force_self_update(true)
                        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(now_secs_u64))
                        .load_psks(p.storage())
                        .map_err(|e| MLSError::Cryptography(format!("eraRoll commit: {e:?}")))?
                        .use_ratchet_tree_extension(false)
                        .build(p.rand(), p.crypto(), &signer, |_| true)
                        .map_err(|e| MLSError::Cryptography(format!("eraRoll build: {e:?}")))?
                        .stage_commit(p)
                        .map_err(|e| MLSError::Cryptography(format!("eraRoll stage: {e:?}")))?;
                    Ok((bundle.into_commit(), None))
                })?;
            let carried_snap = staged.carried_snap.clone();
            let (mut env, pending) = build_commit_transition_envelope(CommitEnvelopeParams {
                conversation_id: &cid,
                transition_id,
                group_id: &convo.group_id,
                prior_gen,
                prior_sv,
                prior,
                actor_did: &self.account_did,
                actor_device_id: &canonical_dev_id,
                signer_public_key: signer.public(),
                auth_gen,
                staged,
                kv_batch: overlay.into_batch(),
                spec: CommitTransitionSpec {
                    body_type: "blue.catbird.chat.defs#commitTransitionBody",
                    signature_domain: "CATBIRD-CHAT-COMMIT\0",
                    manifest: json!({
                        "leafChanges": [],
                        "participantChanges": [],
                    }),
                    leave_request_id: None,
                    recovery_request_id: None,
                    removed_participant_did: None,
                },
            })?;
            env["eraRoll"] = json!(true);
            (env, pending.kv_batch, pending.next, carried_snap)
        };

        let answer = self
            .submit_signed_chat_op(
                &session_token,
                &canonical_dev_id,
                Some(auth_gen),
                catbird_mls::canonical_transport::CanonicalOperation::SubmitTransition,
                &body,
                &signer,
            )
            .await?;
        let seq = answer
            .pointer("/entry/seq")
            .or_else(|| answer.pointer("/result/entry/seq"))
            .and_then(Value::as_i64)
            .unwrap_or(convo.last_seq.saturating_add(1));
        let ts = now_ms();
        let factors = CommitEraFactors {
            explicit_era_roll: true,
            ..CommitEraFactors::default()
        };
        db.write_tx(|tx| {
            kv_batch.apply(tx)?;
            let provider = OpenMlsKvProvider::new(OpenMlsKvStorage::new(tx))?;
            let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&convo.group_id))
                .map_err(|e| MLSError::Internal(format!("reload group after eraRoll: {e:?}")))?
                .ok_or_else(|| MLSError::group_not_found(&cid))?;
            let gen_u64 = convo.generation.max(0) as u64;
            let _ = apply_channel_commit_era_tx(
                tx,
                &group,
                &provider,
                &cid,
                gen_u64,
                &factors,
                &self.account_did,
                ts,
            )?;
            let mut updated_convo = tx
                .get_conversation(&cid)?
                .ok_or_else(|| MLSError::group_not_found(&cid))?;
            updated_convo.epoch = group.epoch().as_u64() as i64;
            // Past unseen entries the cursor stays, so the next sync still reads them.
            if seq == updated_convo.last_seq.saturating_add(1) {
                updated_convo.last_seq = seq;
            }
            updated_convo.updated_at_ms = ts;
            tx.upsert_conversation(&updated_convo)?;
            tx.put_account_meta(
                &format!("conversation_coords:{cid}"),
                &next_coords.to_string(),
                ts,
            )?;
            tx.put_account_meta(
                &format!("metadata_snapshot_json:{cid}"),
                &carried_snap.to_string(),
                ts,
            )?;
            Ok(())
        })?;
        self.get_channel_era_state_impl(&cid)
    }

    /// Fetch and cache (`<300s`, refreshed 30s before expiry) a sequencer-signed channel
    /// membership JWT from `GET /xrpc/blue.catbird.chat.getChannelArchiveToken` (`Spec §7.2`).
    pub(crate) async fn get_channel_archive_token_impl(
        &self,
        conversation_id: &str,
        generation: u64,
        archive_indexer_did: Option<&str>,
    ) -> Result<CachedChannelArchiveToken, MLSError> {
        let cid = conversation_id.trim();
        let ts = now_ms();
        let configured = self.get_channel_archive_indexer_config_impl(cid)?;
        let audience_did = archive_indexer_did
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or(configured.archive_indexer_did)
            .unwrap_or_default();
        let cache_key = archive_token_state_key(cid, generation, &audience_did);

        if let Some(raw) = self
            .require_db_mls()?
            .backend()
            .get_labyrinth_state(&cache_key)?
        {
            if let Ok(cached) = serde_json::from_slice::<CachedChannelArchiveToken>(&raw) {
                if cached
                    .expires_at_ms
                    .saturating_sub(CHANNEL_ARCHIVE_TOKEN_REFRESH_MARGIN_MS)
                    > ts
                {
                    return Ok(cached);
                }
            }
        }

        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let gen_str = generation.to_string();
        let mut params = vec![
            ("actorDeviceId", canonical_dev_id.as_str()),
            ("conversationId", cid),
            ("generation", gen_str.as_str()),
        ];
        if !audience_did.is_empty() {
            params.push(("archiveIndexerDid", audience_did.as_str()));
        }
        let resp = self
            .ds_signed_get(
                &session_token,
                &canonical_dev_id,
                GET_CHANNEL_ARCHIVE_TOKEN_NSID,
                &params,
                &signer,
            )
            .await?;
        let token = resp["token"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| MLSError::Cryptography("getChannelArchiveToken missing token".into()))?
            .to_owned();
        let sequencer_did = resp["sequencerDid"]
            .as_str()
            .ok_or_else(|| {
                MLSError::Cryptography("getChannelArchiveToken missing sequencerDid".into())
            })?
            .to_owned();
        let kid = resp["kid"]
            .as_str()
            .ok_or_else(|| MLSError::Cryptography("getChannelArchiveToken missing kid".into()))?
            .to_owned();
        let audience = resp["audience"]
            .as_str()
            .unwrap_or(&audience_did)
            .to_owned();
        let expires_at_str = resp["expiresAt"].as_str().ok_or_else(|| {
            MLSError::Cryptography("getChannelArchiveToken missing expiresAt".into())
        })?;
        let parsed_exp_ms = chrono::DateTime::parse_from_rfc3339(expires_at_str)
            .map_err(|e| {
                MLSError::Cryptography(format!("getChannelArchiveToken invalid expiresAt: {e}"))
            })?
            .timestamp_millis();
        let max_exp_ms = ts.saturating_add(CHANNEL_ARCHIVE_TOKEN_MAX_TTL_SECS * 1_000);
        let expires_at_ms = parsed_exp_ms.min(max_exp_ms);
        let cached = CachedChannelArchiveToken {
            token,
            sequencer_did,
            kid,
            audience,
            expires_at_ms,
        };
        let encoded = serde_json::to_vec(&cached)?;
        self.require_db_mls()?
            .write_tx(|tx| tx.put_labyrinth_state(&cache_key, &encoded, ts))?;
        Ok(cached)
    }

    async fn ensure_own_era_shard_capability_registered(
        &self,
        cid: &str,
        generation: u64,
        era_id: u64,
        keyring: &mut PersistedChannelKeyring,
    ) -> Result<bool, MLSError> {
        if keyring.registered_cap_eras.contains(&era_id) {
            return Ok(false);
        }
        let space_uri = channel_era_space_uri(&self.account_did, cid, generation, era_id);
        let read_secret = keyring.era_read_secret(era_id)?.ok_or_else(|| {
            MLSError::Cryptography(format!(
                "missing eraReadSecret for era {era_id} capability registration"
            ))
        })?;
        let (_, cap_pk) = derive_channel_era_read_capability(&read_secret, cid, generation, era_id);
        let (own_ep, _) = self
            .resolve_writer_space_endpoint(&self.account_did)
            .await?;
        let body = serde_json::to_vec(&json!({
            "space": space_uri,
            "capPubkeyHex": hex::encode(cap_pk),
        }))?;
        let (status, _) = self
            .own_space_post(&own_ep, REGISTER_CAPABILITY_NSID, body)
            .await?;
        if !(200..300).contains(&status) {
            return Err(MLSError::Transport {
                status: Some(status),
                retryable: status >= 500 || status == 429,
                message: format!("registerCapability failed with HTTP {status} for {space_uri}"),
            });
        }
        keyring.registered_cap_eras.insert(era_id);
        Ok(true)
    }

    /// Flush queued Partridge v2 channel messages (original sends + selected `k=2` witness
    /// copies) to our per-era owner Space shard(s) and, if configured, push-on-flush to the
    /// standalone Archive Indexer (`putChannelArchiveBatch`).
    ///
    /// - Single-epoch v6 batches (batches NEVER span epochs).
    /// - Writes **ZERO** `blue.catbird.partridge.mek` records.
    /// - Lazily registers the per-era Ed25519 read capability on first flush in an era.
    /// - Publishes deterministic `eraLink` on era opening for `SharedUnlimited` channels.
    /// - Coalesces `OwnerMailbox` `channelKeyring` writes (Mode B immediate, Mode A 15m / 32 epochs).
    pub(crate) async fn flush_channel_archive_v2_impl(
        &self,
        conversation_id: &str,
    ) -> Result<ChannelArchiveFlushReport, MLSError> {
        let cid = conversation_id.trim();
        let ts = now_ms();
        let now_u64 = ts.max(0) as u64;
        let (_, canonical_dev_id) = self.require_live_session()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let transport_signer = WasmChannelTransportSigner::new(&signer)?;

        let generation = self
            .require_db_mls()?
            .backend()
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::group_not_found(cid))?
            .generation
            .max(0) as u64;
        let (own_ep, _) = self
            .resolve_writer_space_endpoint(&self.account_did)
            .await?;
        let indexer_target = self.resolve_indexer_endpoint_and_did(cid)?;
        let created_at = labyrinth::records::datetime_from_ms(now_u64);

        let mut batches_written_to_shard = 0u32;
        let mut batches_pushed_to_indexer = 0u32;
        let mut items_archived = 0u32;
        let mut witness_items_archived = 0u32;
        let mut era_link_published = false;
        let mut capability_registered = false;
        let mut dropped_rows = false;
        let mut first_seal_err: Option<MLSError> = None;
        let mut first_flush_err: Option<MLSError> = None;
        let mut host_unavailable = false;
        let mut attempted_links: BTreeSet<(u64, u64)> = BTreeSet::new();

        // Rows that stay queued (no covering key yet, or a refused batch) are paged past, so a
        // full page of them never hides the messages behind it.
        let mut after: Option<(i64, String)> = None;
        while !host_unavailable {
            let queued_rows = self
                .require_db_mls()?
                .backend()
                .list_labyrinth_queue_after(cid, after.as_ref(), FLUSH_PAGE_ROWS)?;
            let Some(last) = queued_rows.last() else {
                break;
            };
            after = Some((last.seq, last.item_id.clone()));

            // Group queued payloads strictly by `(generation, era_id, epoch, is_witness)` so no
            // batch ever spans epochs or mixes original vs witness items! Isolate corrupt rows
            // so one bad queued row cannot wedge flushing of the rest of the channel.
            let mut generations: BTreeMap<u64, FlushGeneration> = BTreeMap::new();
            let mut grouped: BTreeMap<
                (u64, u64, u64, bool),
                Vec<(String /* item_id */, labyrinth::message::SealedMessage)>,
            > = BTreeMap::new();
            let mut dequeued_ids: Vec<String> = Vec::new();

            for row in &queued_rows {
                let parsed =
                    serde_json::from_slice::<QueuedLabyrinthArchivePayload>(&row.payload_bytes)
                        .map_err(MLSError::from)
                        .and_then(|payload| {
                            let parts = parse_queued_channel_receipt(&payload)?;
                            Ok((payload, parts))
                        });
                let (payload, (frame_nonce, frame_bytes, receipt)) = match parsed {
                    Ok(parsed) => parsed,
                    Err(e) => {
                        tracing::warn!(
                            cid,
                            item_id = %row.item_id,
                            error = %e,
                            "dropping malformed queued channel archive row"
                        );
                        dequeued_ids.push(row.item_id.clone());
                        dropped_rows = true;
                        continue;
                    }
                };
                let row_generation = receipt.generation;
                if let std::collections::btree_map::Entry::Vacant(slot) =
                    generations.entry(row_generation)
                {
                    slot.insert(FlushGeneration::load(
                        self.require_db_mls()?.backend(),
                        cid,
                        row_generation,
                        now_u64,
                    )?);
                }
                let flushing = &generations[&row_generation];
                let epoch = receipt.signed.payload.epoch;
                let (era_id, epoch_key) = match flushing.keyring.epoch_archive_key_strict(
                    flushing.visibility().archive_mode(),
                    None,
                    epoch,
                    Some(&flushing.state),
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(
                            cid,
                            item_id = %row.item_id,
                            generation = row_generation,
                            epoch,
                            error = %e,
                            "skipping queued channel archive row without covering era key"
                        );
                        first_seal_err.get_or_insert(e);
                        continue;
                    }
                };
                let is_witness = payload.sender_did != self.account_did;
                match seal_channel_message(
                    &epoch_key,
                    cid,
                    row_generation,
                    era_id,
                    epoch,
                    &self.account_did,
                    &payload.message_id,
                    payload.created_at_ms.max(0) as u64,
                    &frame_nonce,
                    &frame_bytes,
                    &receipt,
                    &transport_signer,
                ) {
                    Ok(sealed) => grouped
                        .entry((row_generation, era_id, epoch, is_witness))
                        .or_default()
                        .push((row.item_id.clone(), sealed)),
                    Err(e) => {
                        let err = MLSError::Cryptography(format!("seal_channel_message: {e}"));
                        tracing::warn!(
                            cid,
                            item_id = %row.item_id,
                            error = %err,
                            "skipping queued channel archive row that failed sealing"
                        );
                        first_seal_err.get_or_insert(err);
                    }
                }
            }

            // Each batch commits on its own: one that fails must not discard the dequeues and
            // link/capability progress of batches already durable on the shard, or the next
            // flush would archive those messages a second time.
            for ((row_generation, era_id, epoch, is_witness), batch_items) in grouped {
                let Some(flushing) = generations.get_mut(&row_generation) else {
                    continue;
                };
                let visibility = flushing.visibility();
                let group_result = async {
                    let (_, epoch_key) = flushing.keyring.epoch_archive_key_strict(
                        visibility.archive_mode(),
                        Some(era_id),
                        epoch,
                        Some(&flushing.state),
                    )?;
                    if self.ensure_own_era_shard_capability_registered(
                        cid,
                        row_generation,
                        era_id,
                        &mut flushing.keyring, ).await? {
                        capability_registered = true;
                        flushing.registered_cap_eras.insert(era_id);
                    }

                    // The deterministic eraLink (unlimited `shared` channels only) also travels
                    // inline to the Archive Indexer.
                    let mut inline_era_link: Option<IndexedEraLinkWire> = None;
                    if should_publish_era_link(visibility) {
                        if let Some(link) = flushing.keyring.era_links.get(&era_id) {
                            let ct = STANDARD.decode(&link.ciphertext_b64).map_err(|e| {
                                MLSError::Internal(format!("decode cached eraLink b64: {e}"))
                            })?;
                            inline_era_link = Some(IndexedEraLinkWire {
                                era_id: link.era_id,
                                opening_epoch: link.opening_epoch,
                                ciphertext: ct,
                            });
                        }
                    }

                    let mut pending = batch_items.into_iter().peekable();
                    while pending.peek().is_some() {
                        // A shard record and an indexer request both have a size limit, so a
                        // busy epoch becomes several batches.
                        let mut builder = ChannelBatchBuilder::new(
                            cid,
                            row_generation,
                            era_id,
                            epoch,
                            &epoch_key,
                        )
                        .map_err(|e| {
                            MLSError::Cryptography(format!("ChannelBatchBuilder::new: {e}"))
                        })?;
                        let mut chunk_sealed = Vec::new();
                        let mut chunk_ids = Vec::new();
                        while let Some((item_id, sealed)) =
                            pending.next_if(|(_, sealed)| !builder.would_overflow(sealed))
                        {
                            if let Err(e) = builder.push(sealed.clone()) {
                                let err = MLSError::Cryptography(format!(
                                    "ChannelBatchBuilder::push: {e}"
                                ));
                                tracing::warn!(
                                    cid,
                                    %item_id,
                                    error = %err,
                                    "skipping queued channel archive row that no batch accepts"
                                );
                                first_seal_err.get_or_insert(err);
                                continue;
                            }
                            chunk_sealed.push(sealed);
                            chunk_ids.push(item_id);
                        }
                        if chunk_ids.is_empty() {
                            continue;
                        }
                        let (batch_record, first_seq) =
                            builder.finish(created_at.clone()).map_err(|e| {
                                MLSError::Cryptography(format!("ChannelBatchBuilder::finish: {e}"))
                            })?;

                        // Write the single-epoch v6 batch (ZERO MEK records!) to the per-era
                        // owner shard. The eraLink is written separately below: `applyWrites`
                        // is atomic, so a refused link write would otherwise refuse the
                        // messages with it.
                        let space_uri = channel_era_space_uri(
                            &self.account_did,
                            cid,
                            row_generation,
                            era_id,
                        );
                        let apply_body = serde_json::to_vec(&json!({
                            "space": space_uri,
                            "repo": self.account_did,
                            "writes": [{
                                "$type": "com.atproto.space.applyWrites#create",
                                "collection": labyrinth::records::nsid::BATCH,
                                "rkey": self.next_channel_batch_tid(first_seq),
                                "value": serde_json::to_value(&batch_record)?,
                            }],
                        }))?;
                        let (shard_status, _) = self.own_space_post(&own_ep, APPLY_WRITES_SPACE_NSID, apply_body).await?;
                        if !(200..300).contains(&shard_status) {
                            return Err(MLSError::Transport {
                                status: Some(shard_status),
                                retryable: shard_status >= 500 || shard_status == 429,
                                message: format!(
                                    "per-era shard applyWrites failed with HTTP {} for {space_uri}",
                                    shard_status
                                ),
                            });
                        }
                        batches_written_to_shard = batches_written_to_shard.saturating_add(1);
                        let count_u32 = chunk_ids.len() as u32;
                        items_archived = items_archived.saturating_add(count_u32);
                        if is_witness {
                            witness_items_archived =
                                witness_items_archived.saturating_add(count_u32);
                        }
                        dequeued_ids.extend(chunk_ids);

                        if should_publish_era_link(visibility)
                            && attempted_links.insert((row_generation, era_id))
                        {
                            if let Some(link) = flushing
                                .keyring
                                .era_links
                                .get_mut(&era_id)
                                .filter(|link| !link.published_to_shard)
                            {
                                match self.put_own_era_link(
                                    &own_ep,
                                    cid,
                                    row_generation,
                                    link, &created_at, ).await {
                                    Ok(()) => {
                                        link.published_to_shard = true;
                                        flushing.published_link_eras.insert(era_id);
                                        era_link_published = true;
                                    }
                                    Err(error) => tracing::warn!(
                                        cid,
                                        era_id,
                                        %error,
                                        "eraLink not published; it stays pending for the next flush"
                                    ),
                                }
                            }
                        }

                        // Push-on-flush to standalone Archive Indexer (best-effort: shard is durable authority).
                        if let Some((ref indexer_did, ref indexer_ep)) = indexer_target {
                            if let Ok(token) = self.get_channel_archive_token_impl(cid, row_generation, Some(indexer_did)).await {
                                let put_body_val = build_put_channel_archive_batch_json(
                                    cid,
                                    row_generation,
                                    era_id,
                                    epoch,
                                    first_seq,
                                    &self.account_did,
                                    &canonical_dev_id,
                                    &transport_signer.pk,
                                    is_witness,
                                    &chunk_sealed,
                                    inline_era_link.as_ref(),
                                    |transcript| {
                                        let sig = signer.sign(transcript).map_err(|e| {
                                            MLSError::Cryptography(format!(
                                                "sign archive batch: {e:?}"
                                            ))
                                        })?;
                                        sig.try_into().map_err(|_| {
                                            MLSError::Cryptography(
                                                "writerSignature not 64 bytes".into(),
                                            )
                                        })
                                    },
                                )?;
                                let put_resp = self.archive_http(self.http.post(format!("{indexer_ep}/xrpc/{PUT_CHANNEL_ARCHIVE_BATCH_NSID}")).header("content-type", "application/json").bearer_auth(&token.token).body(serde_json::to_vec(&put_body_val)?)).await;
                                if let Ok(r) = put_resp {
                                    if (200..300).contains(&r.status) {
                                        batches_pushed_to_indexer =
                                            batches_pushed_to_indexer.saturating_add(1);
                                    }
                                }
                            }
                        }
                    }
                    Ok::<(), MLSError>(()) }.await;
                if let Err(err) = group_result {
                    tracing::warn!(
                        cid,
                        generation = row_generation,
                        era_id,
                        epoch,
                        error = %err,
                        "channel archive batch failed; its messages stay queued"
                    );
                    host_unavailable = matches!(
                        err,
                        MLSError::Transport { status: None, .. }
                            | MLSError::Transport {
                                retryable: true,
                                ..
                            }
                    );
                    first_flush_err.get_or_insert(err);
                    if host_unavailable {
                        break;
                    }
                }
            }

            self.require_db_mls()?.write_tx(|tx| {
                for id in &dequeued_ids {
                    tx.dequeue_conversation_item(cid, id)?;
                }
                save_flush_progress(tx, cid, &generations, ts)
            })?;
        }

        // An eraLink whose write failed earlier would otherwise wait for another message in
        // its own era, which may never come once the channel has rolled past it.
        let mut current =
            FlushGeneration::load(self.require_db_mls()?.backend(), cid, generation, now_u64)?;
        if !host_unavailable && should_publish_era_link(current.visibility()) {
            let registered = &current.keyring.registered_cap_eras;
            for (era_id, link) in current.keyring.era_links.iter().filter(|(era_id, link)| {
                !link.published_to_shard
                    && registered.contains(era_id)
                    && !attempted_links.contains(&(generation, **era_id))
            }) {
                match self
                    .put_own_era_link(&own_ep, cid, generation, link, &created_at)
                    .await
                {
                    Ok(()) => {
                        current.published_link_eras.insert(*era_id);
                        era_link_published = true;
                    }
                    Err(error) => {
                        tracing::warn!(
                            cid,
                            era_id,
                            %error,
                            "pending eraLink still not published; retrying on the next flush"
                        );
                        break;
                    }
                }
            }
        }
        let era_id = current.state.era_id;
        if !current.published_link_eras.is_empty() {
            let generations = BTreeMap::from([(generation, current)]);
            self.require_db_mls()?
                .write_tx(|tx| save_flush_progress(tx, cid, &generations, ts))?;
        }

        // Coalesced `channelKeyring` flush to `OwnerMailbox` (non-fatal if mailbox not enabled).
        let keyring_entries_flushed = self
            .flush_channel_keyring_to_mailbox_impl(cid, false)
            .await
            .unwrap_or(0);

        if let Some(err) = first_flush_err {
            return Err(err);
        }
        if let Some(err) = first_seal_err.filter(|_| items_archived == 0 && !dropped_rows) {
            return Err(err);
        }

        Ok(ChannelArchiveFlushReport {
            conversation_id: cid.to_owned(),
            generation,
            era_id,
            batches_written_to_shard,
            batches_pushed_to_indexer,
            items_archived,
            witness_items_archived,
            era_link_published,
            capability_registered,
            keyring_entries_flushed,
            mek_records_written: 0,
        })
    }

    /// Write this account's deterministic `eraLink` record into its own per-era shard.
    /// `com.atproto.space.putRecord` creates or replaces the record, whereas an
    /// `applyWrites#update` is refused by Space hosts while the record does not exist yet.
    async fn put_own_era_link(
        &self,
        own_endpoint: &str,
        conversation_id: &str,
        generation: u64,
        link: &PersistedEraLink,
        created_at: &str,
    ) -> Result<(), MLSError> {
        let ciphertext = STANDARD
            .decode(&link.ciphertext_b64)
            .map_err(|e| MLSError::Internal(format!("decode cached eraLink b64: {e}")))?;
        let record = labyrinth::records::EraLinkRecord::new(
            conversation_id,
            generation,
            link.era_id,
            link.opening_epoch,
            ciphertext,
            created_at.to_owned(),
        )
        .map_err(|e| MLSError::Cryptography(format!("EraLinkRecord: {e}")))?;
        let space_uri =
            channel_era_space_uri(&self.account_did, conversation_id, generation, link.era_id);
        let body = serde_json::to_vec(&json!({
            "space": space_uri,
            "repo": self.account_did,
            "collection": labyrinth::records::nsid::ERA_LINK,
            "rkey": record.rkey(),
            "record": serde_json::to_value(&record)?,
        }))?;
        let (status, _) = self
            .own_space_post(own_endpoint, PUT_RECORD_SPACE_NSID, body)
            .await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        Err(MLSError::Transport {
            status: Some(status),
            retryable: status >= 500 || status == 429,
            message: format!(
                "per-era shard putRecord(eraLink) failed with HTTP {} for {space_uri}",
                status
            ),
        })
    }

    /// Flush pending `channelKeyring` entries for `conversation_id` to `OwnerMailbox`.
    pub(crate) async fn flush_channel_keyring_to_mailbox_impl(
        &self,
        conversation_id: &str,
        force: bool,
    ) -> Result<u32, MLSError> {
        let cid = conversation_id.trim();
        let ts = now_ms();
        let now_u64 = ts.max(0) as u64;
        let (generation, keyring) = {
            let backend = self.require_db_mls()?.backend();
            let convo = backend
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let generation = convo.generation.max(0) as u64;
            (generation, load_keyring(backend, cid, generation)?)
        };
        let snapshot_pending = keyring.pending_keyring_entries.clone();
        let mut buf = keyring.to_flush_buffer()?;
        if buf.is_empty() || (!force && !buf.should_flush(now_u64)) {
            return Ok(0);
        }
        let mut session = self
            .wasm_archive_deps()?
            .enable()
            .await
            .map_err(|e| MLSError::Internal(e.to_string()))?;
        if let Ok(Ok(remote)) = session.get_channel_keyring(cid, generation).await {
            buf.reconcile_sibling_entries(&remote);
        }
        let entries = buf.take_pending();
        let count = entries.len() as u32;
        if count > 0 {
            session
                .upsert_channel_keyring_entries(cid, generation, entries)
                .await
                .map_err(|e| MLSError::Internal(format!("upsert channelKeyring: {e}")))?
                .map_err(|e| MLSError::Cryptography(format!("labyrinth channelKeyring: {e}")))?;
        }
        // Entries queued while the upload was in flight stay pending.
        self.require_db_mls()?.write_tx(|tx| {
            let mut current = load_keyring(tx, cid, generation)?;
            for done in &snapshot_pending {
                if let Some(at) = current
                    .pending_keyring_entries
                    .iter()
                    .position(|entry| entry == done)
                {
                    current.pending_keyring_entries.remove(at);
                }
            }
            if current.pending_keyring_entries.is_empty() {
                current.first_pending_keyring_at_ms = None;
            }
            save_keyring(tx, cid, generation, &current, ts)
        })?;
        Ok(count)
    }

    /// Restore `channelKeyring` entries for `conversation_id` from `OwnerMailbox`.
    pub(crate) async fn restore_channel_keyring_from_mailbox_impl(
        &self,
        conversation_id: &str,
    ) -> Result<u32, MLSError> {
        let cid = conversation_id.trim();
        let ts = now_ms();
        let now_u64 = ts.max(0) as u64;
        let generation = self
            .require_db_mls()?
            .backend()
            .get_conversation(cid)?
            .ok_or_else(|| MLSError::group_not_found(cid))?
            .generation
            .max(0) as u64;
        let mut session = self
            .wasm_archive_deps()?
            .enable()
            .await
            .map_err(|e| MLSError::Internal(e.to_string()))?;
        let remote = session
            .get_channel_keyring(cid, generation)
            .await
            .map_err(|e| MLSError::Internal(e.to_string()))?
            .map_err(|e| MLSError::Internal(e.to_string()))?;
        if remote.is_empty() {
            return Ok(0);
        }
        self.require_db_mls()?.write_tx(|tx| {
            let mut current = load_keyring(tx, cid, generation)?;
            let merged = current.merge_from_mailbox_entries(generation, &remote, now_u64)?;
            let mut buf = current.to_flush_buffer()?;
            buf.reconcile_sibling_entries(&remote);
            current.overwrite_flush_buffer(&buf, now_u64);
            save_keyring(tx, cid, generation, &current, ts)?;
            Ok(merged)
        })
    }

    async fn read_channel_era_owner_shard_parts(
        &self,
        writer_did: &str,
        cid: &str,
        generation: u64,
        era_id: u64,
        read_secret: Option<&EraReadSecret>,
    ) -> Result<ChannelEraShardRead, MLSError> {
        let read_secret = read_secret.ok_or_else(|| MLSError::NotAuthorized {
            reason: format!(
                "missing eraReadSecret for channel {cid} gen {generation} era {era_id}"
            ),
        })?;
        let (sk_seed, _) = derive_channel_era_read_capability(read_secret, cid, generation, era_id);
        let sk_seed = Zeroizing::new(sk_seed);
        let space_uri = channel_era_space_uri(writer_did, cid, generation, era_id);
        let (endpoint, host_did) = self.resolve_writer_space_endpoint(writer_did).await?;

        let now_secs = now_ms().max(0) / 1_000;
        let cred_sk = ephemeral_credential_key()?;
        let claims = atproto_spaces::capability::SpaceReadCapClaims {
            iss: self.account_did.clone(),
            aud: host_did.clone(),
            sub: space_uri.clone(),
            jti: uuid::Uuid::new_v4().to_string(),
            iat: now_secs,
            exp: now_secs + atproto_spaces::capability::SPACE_READ_CAP_MAX_LIFETIME_SECS,
        };
        let cap_jwt = atproto_spaces::capability::mint_space_read_cap_jwt(&sk_seed, &claims)
            .map_err(|e| MLSError::Cryptography(format!("mint era read cap JWT: {e}")))?;
        let auth_body = serde_json::to_vec(&json!({
            "space": space_uri,
            "credentialKey": atproto_spaces::kem::encode_p256_did_key(&cred_sk.public_key()),
            "capabilityProof": cap_jwt,
        }))?;
        let auth_resp = self
            .archive_http(
                self.http
                    .post(format!("{endpoint}/xrpc/{AUTHORIZE_SPACE_SYNC_NSID}"))
                    .header("content-type", "application/json")
                    .body(auth_body),
            )
            .await?;
        if auth_resp.status == 403 || auth_resp.status == 401 {
            return Err(MLSError::NotAuthorized {
                reason: format!(
                    "per-era shard authorizeSpaceSync denied (HTTP {}) for {space_uri}",
                    auth_resp.status
                ),
            });
        }
        if !(200..300).contains(&auth_resp.status) {
            return Err(MLSError::Transport {
                status: Some(auth_resp.status),
                retryable: auth_resp.status >= 500 || auth_resp.status == 429,
                message: format!(
                    "per-era shard authorizeSpaceSync HTTP {} for {space_uri}",
                    auth_resp.status
                ),
            });
        }
        let auth_json: Value = serde_json::from_slice(&auth_resp.body)?;
        let cred_jwt = auth_json["credential"].as_str().ok_or_else(|| {
            MLSError::Cryptography("authorizeSpaceSync missing credential".into())
        })?;

        let shard = ShardListing {
            endpoint: &endpoint,
            host_did: &host_did,
            writer_did,
            space_uri: &space_uri,
            cred_sk: &cred_sk,
            cred_jwt,
        };
        let items = self
            .list_shard_records(&shard, labyrinth::records::nsid::BATCH)
            .await?
            .into_iter()
            .filter_map(|value| serde_json::from_value::<labyrinth::records::Batch>(value).ok())
            .filter_map(|batch| batch.to_messages().ok())
            .flatten()
            .collect();
        // A failed link listing only hides older eras, so the messages read above still count.
        let (era_links, era_link_error) = match self
            .list_shard_records(&shard, labyrinth::records::nsid::ERA_LINK)
            .await
        {
            Ok(values) => (
                values
                    .into_iter()
                    .filter_map(|value| {
                        serde_json::from_value::<labyrinth::records::EraLinkRecord>(value).ok()
                    })
                    .map(|link| ParsedIndexedEraLink {
                        generation: link.generation,
                        era_id: link.era_id,
                        opening_epoch: link.opening_epoch,
                        ciphertext: link.ciphertext.0,
                    })
                    .collect(),
                None,
            ),
            Err(err) => (Vec::new(), Some(err)),
        };
        Ok(ChannelEraShardRead {
            items,
            era_links,
            era_link_error,
        })
    }

    /// Every record value of one shard collection. Each page request carries its own signature.
    async fn list_shard_records(
        &self,
        shard: &ShardListing<'_>,
        collection: &str,
    ) -> Result<Vec<Value>, MLSError> {
        let space_uri = shard.space_uri;
        let mut values = Vec::new();
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_SHARD_LIST_PAGES {
            let mut params = vec![
                ("collection", collection),
                ("limit", "100"),
                ("repo", shard.writer_did),
                ("space", space_uri),
            ];
            if let Some(cursor) = cursor.as_deref() {
                params.push(("cursor", cursor));
            }
            let query = catbird_mls::client::chat_wire::canonical_query_string(&params);
            let signed = atproto_spaces::http_signature::sign_credential_request_minimal(
                shard.cred_sk,
                shard.cred_jwt,
                shard.host_did,
            )
            .map_err(|e| MLSError::Cryptography(format!("sign shard listRecords: {e}")))?;
            let out = self
                .archive_http(
                    self.http
                        .get(format!(
                            "{}/xrpc/{LIST_SPACE_RECORDS_NSID}?{query}",
                            shard.endpoint
                        ))
                        .header("accept", "application/json")
                        .header("authorization", signed.authorization)
                        .header("atproto-space-audience", signed.atproto_space_audience)
                        .header("signature-input", signed.signature_input)
                        .header("signature", signed.signature),
                )
                .await?;
            if !(200..300).contains(&out.status) {
                return Err(MLSError::Transport {
                    status: Some(out.status),
                    retryable: out.status >= 500 || out.status == 429,
                    message: format!(
                        "per-era shard listRecords({collection}) HTTP {} for {space_uri}",
                        out.status
                    ),
                });
            }
            let mut body: Value = serde_json::from_slice(&out.body)?;
            if let Some(records) = body["records"].as_array_mut() {
                values.extend(
                    records
                        .iter_mut()
                        .map(|record| match record.get_mut("value") {
                            Some(value) => value.take(),
                            None => record.take(),
                        }),
                );
            }
            match body["cursor"].as_str().filter(|next| !next.is_empty()) {
                None => return Ok(values),
                Some(next) if !seen_cursors.insert(next.to_owned()) => {
                    return Err(MLSError::InvalidState(format!(
                        "per-era shard listRecords({collection}) repeated cursor for {space_uri}"
                    )));
                }
                Some(next) => cursor = Some(next.to_owned()),
            }
        }
        Err(MLSError::InvalidState(format!(
            "per-era shard listRecords({collection}) exceeded max pages ({MAX_SHARD_LIST_PAGES}) for {space_uri}"
        )))
    }

    async fn resolve_sequencer_receipt_key_sec1_async(
        &self,
        session_token: &str,
        sequencer_did: &str,
        kid: &str,
    ) -> Result<Vec<u8>, MLSError> {
        let full_kid = if kid.starts_with('#') {
            format!("{sequencer_did}{kid}")
        } else {
            kid.to_owned()
        };
        let frag = full_kid
            .split_once('#')
            .map(|(_, f)| f)
            .unwrap_or("mls-receipt-1");
        let doc_bytes = self
            .resolve_did_document(session_token, sequencer_did)
            .await?
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "missing DID document for sequencer {sequencer_did}"
                ))
            })?;
        let doc: Value = serde_json::from_slice(&doc_bytes)?;
        let methods = doc["verificationMethod"]
            .as_array()
            .ok_or_else(|| MLSError::Cryptography("DID doc missing verificationMethod".into()))?;
        for vm in methods {
            let id = vm["id"].as_str().unwrap_or_default();
            if id == full_kid || id == format!("#{frag}") {
                if let Some(mb) = vm["publicKeyMultibase"].as_str() {
                    let (_, raw) = multibase::decode(mb).map_err(|e| {
                        MLSError::Cryptography(format!("decode receipt key multibase: {e}"))
                    })?;
                    if raw.len() == 35 && raw[0] == 0x80 && raw[1] == 0x24 {
                        return Ok(raw[2..].to_vec());
                    }
                    return Ok(raw);
                }
            }
        }
        Err(MLSError::Cryptography(format!(
            "sequencer DID document {sequencer_did} missing receipt key {full_kid}"
        )))
    }

    fn load_known_channel_control_seqs(&self, cid: &str) -> Result<BTreeSet<u64>, MLSError> {
        let backend = self.require_db_mls()?.backend();
        let mut seqs = BTreeSet::new();
        if let Ok(ops) = backend.list_pending_ops_by_kind("labyrinth_control_marker") {
            for (_key, payload_json) in ops {
                if let Ok(val) = serde_json::from_str::<Value>(&payload_json) {
                    if val["conversation_id"].as_str() == Some(cid)
                        || val["conversationId"].as_str() == Some(cid)
                    {
                        if let Some(s) = val["seq"].as_u64() {
                            seqs.insert(s);
                        }
                    }
                }
            }
        }
        Ok(seqs)
    }

    /// 1-request channel scrollback via `blue.catbird.partridge.getChannelArchivePage` with full
    /// local cryptographic verification (`AEAD` + `I13` ES256 + `OSA` Ed25519 + `D-1`),
    /// deterministic `eraLink` walking, and transparent per-era owner Space shard fallback
    /// (`Spec §7.2`, Task W3-3).
    pub(crate) async fn fetch_channel_scrollback_page_impl(
        &self,
        conversation_id: &str,
        before_seq: Option<u64>,
        after_seq: Option<u64>,
        era_id_filter: Option<u64>,
        limit: Option<u32>,
    ) -> Result<ChannelScrollbackPage, MLSError> {
        let cid = conversation_id.trim();
        let ts = now_ms();
        let now_u64 = ts.max(0) as u64;

        let clamped_limit = limit
            .unwrap_or(CHANNEL_ARCHIVE_DEFAULT_PAGE_LIMIT)
            .clamp(1, CHANNEL_ARCHIVE_MAX_PAGE_LIMIT);
        let session_token = self.live_session().map(|(t, _)| t).unwrap_or_default();

        let (convo, state, mut keyring) = {
            let backend = self.require_db_mls()?.backend();
            let convo = backend
                .get_conversation(cid)?
                .ok_or_else(|| MLSError::group_not_found(cid))?;
            let generation = convo.generation.max(0) as u64;
            let state =
                load_era_state(backend, cid, generation)?.unwrap_or(PersistedChannelEraState {
                    era_id: 0,
                    opening_epoch: 0,
                    opened_local_ms: Some(now_u64),
                    history_visibility: resolve_visibility_for_channel(backend, cid, None)?,
                    era_archive_unavailable: false,
                });
            let keyring = load_keyring(backend, cid, generation)?;
            (convo, state, keyring)
        };
        let generation = convo.generation.max(0) as u64;
        let sequencer_did = convo.sequencer_did.clone();
        let mode = state.history_visibility.to_labyrinth().archive_mode();

        let mut receipt_key_cache: BTreeMap<(String, String), Vec<u8>> = BTreeMap::new();
        let mut d1_key_cache: BTreeMap<String, Vec<(String, Vec<u8>)>> = BTreeMap::new();

        let mut verified_by_seq: BTreeMap<u64, (VerifiedChannelArchiveMessage, i64)> =
            BTreeMap::new();
        let mut recovered_era_roots: Vec<(EraState, EraRoot)> = Vec::new();
        let mut rejected_item_count = 0u32;
        let mut recovered_era_links = 0u32;
        let mut witness_recovered_count = 0u32;
        let mut fallback_reason: Option<String> = None;
        let mut indexer_succeeded = false;
        let mut next_before_seq = None;
        let mut next_after_seq = None;
        let mut has_more = false;
        let mut need_shard_fallback = false;

        // Phase 1: 1-request `getChannelArchivePage` from Archive Indexer (if configured).
        if let Some((indexer_did, indexer_ep)) = self.resolve_indexer_endpoint_and_did(cid)? {
            match self
                .get_channel_archive_token_impl(cid, generation, Some(&indexer_did))
                .await
            {
                Ok(token) => {
                    let query = build_get_channel_archive_page_query(
                        cid,
                        generation,
                        before_seq,
                        after_seq,
                        era_id_filter,
                        Some(clamped_limit),
                    );
                    let resp_res = send_bounded_http(
                        self.http
                            .get(format!(
                                "{indexer_ep}/xrpc/{GET_CHANNEL_ARCHIVE_PAGE_NSID}?{query}"
                            ))
                            .bearer_auth(&token.token)
                            .header("accept", "application/json"),
                        crate::security_policy::MAX_PUBLIC_API_RESPONSE_BYTES,
                        crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
                        crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
                    )
                    .await;
                    match resp_res {
                        Ok(resp) if (200..300).contains(&resp.status) => {
                            match parse_get_channel_archive_page_response(&resp.body) {
                                Ok(page) => {
                                    indexer_succeeded = true;
                                    next_before_seq = page.next_before_seq;
                                    next_after_seq = page.next_after_seq;
                                    has_more = page.has_more;
                                    rejected_item_count = rejected_item_count
                                        .saturating_add(page.malformed_entry_count);
                                    if page.malformed_entry_count > 0 {
                                        need_shard_fallback = true;
                                        fallback_reason = Some(format!(
                                            "malformed {} indexed entries",
                                            page.malformed_entry_count
                                        ));
                                    }
                                    if !page.era_links.is_empty() {
                                        let mut candidates = EraLinkCandidates::default();
                                        for link in &page.era_links {
                                            candidates.add(
                                                link.generation,
                                                link.era_id,
                                                link.ciphertext.clone(),
                                            );
                                        }
                                        let recovered = keyring.walk_and_ingest_era_links(
                                            cid,
                                            generation,
                                            &candidates,
                                            now_u64,
                                        )?;
                                        recovered_era_links = recovered_era_links
                                            .saturating_add(recovered.len() as u32);
                                        recovered_era_roots.extend(recovered);
                                    }

                                    // Pre-fetch receipt keys & D-1 device keys asynchronously before sync verification.
                                    for entry in &page.entries {
                                        if let Some(ref rcpt) = entry.item.sequencer_receipt {
                                            let seq_did_ref = &rcpt.signed.payload.sequencer_did;
                                            let kid_ref = &rcpt.signed.key_id;
                                            let rkey = (seq_did_ref.clone(), kid_ref.clone());
                                            if let std::collections::btree_map::Entry::Vacant(e) =
                                                receipt_key_cache.entry(rkey)
                                            {
                                                if let Ok(sec1) = self
                                                    .resolve_sequencer_receipt_key_sec1_async(
                                                        &session_token,
                                                        seq_did_ref,
                                                        kid_ref,
                                                    )
                                                    .await
                                                {
                                                    e.insert(sec1);
                                                }
                                            }
                                            let sdid = &rcpt.original_sender_attestation.sender_did;
                                            if !d1_key_cache.contains_key(sdid) {
                                                if let Ok(pairs) = self
                                                    .verify_peer_device_keys_via_pds(
                                                        &session_token,
                                                        sdid,
                                                    )
                                                    .await
                                                {
                                                    d1_key_cache.insert(sdid.clone(), pairs);
                                                }
                                            }
                                        }
                                        if !d1_key_cache.contains_key(&entry.writer_did) {
                                            if let Ok(pairs) = self
                                                .verify_peer_device_keys_via_pds(
                                                    &session_token,
                                                    &entry.writer_did,
                                                )
                                                .await
                                            {
                                                d1_key_cache
                                                    .insert(entry.writer_did.clone(), pairs);
                                            }
                                        }
                                    }

                                    for entry in &page.entries {
                                        if entry.conversation_id != cid
                                            || entry.generation != generation
                                        {
                                            rejected_item_count =
                                                rejected_item_count.saturating_add(1);
                                            need_shard_fallback = true;
                                            continue;
                                        }
                                        let Ok((_, epoch_key)) = keyring.epoch_archive_key(
                                            mode,
                                            Some(entry.era_id),
                                            entry.epoch,
                                        ) else {
                                            rejected_item_count =
                                                rejected_item_count.saturating_add(1);
                                            continue;
                                        };
                                        let batch_meta =
                                            match (entry.batch_sha256, entry.writer_signature) {
                                                (Some(sha), Some(sig)) => {
                                                    Some((entry.first_seq, sha, sig))
                                                }
                                                _ => None,
                                            };
                                        let mut resolve_rcpt = |s: &str, k: &str| {
                                            receipt_key_cache
                                                .get(&(s.to_owned(), k.to_owned()))
                                                .cloned()
                                                .ok_or_else(|| {
                                                    MLSError::Cryptography(format!(
                                                        "missing receipt key {s}#{k}"
                                                    ))
                                                })
                                        };
                                        let mut verify_d1 = |did: &str,
                                                             device_id: Option<&str>,
                                                             pubkey: &[u8; 32],
                                                             _issued_at_ms: i64| {
                                            let matched = d1_key_cache.get(did).is_some_and(|ks| {
                                                ks.iter().any(|(dev, pk)| {
                                                    device_id.is_none_or(|d| d == dev)
                                                        && pk.as_slice() == pubkey.as_slice()
                                                })
                                            });
                                            if matched {
                                                Ok(())
                                            } else {
                                                Err(MLSError::Cryptography(format!(
                                                    "O12: D-1 device key rejected for {did}#{device_id:?}"
                                                )))
                                            }
                                        };
                                        match verify_and_open_channel_archive_item(
                                            cid,
                                            generation,
                                            &sequencer_did,
                                            entry.era_id,
                                            entry.epoch,
                                            &entry.writer_did,
                                            Some(&entry.writer_device_id),
                                            entry.is_witness,
                                            batch_meta,
                                            &entry.item,
                                            &epoch_key,
                                            &mut resolve_rcpt,
                                            &mut verify_d1,
                                        ) {
                                            Ok(verified) => {
                                                let replace = match verified_by_seq
                                                    .get(&verified.seq)
                                                {
                                                    None => true,
                                                    Some((existing, _)) => {
                                                        existing.is_witness && !verified.is_witness
                                                    }
                                                };
                                                if replace {
                                                    verified_by_seq.insert(
                                                        verified.seq,
                                                        (verified, item_issued_at_ms(&entry.item)),
                                                    );
                                                }
                                            }
                                            Err(_) => {
                                                rejected_item_count =
                                                    rejected_item_count.saturating_add(1);
                                                need_shard_fallback = true;
                                                if fallback_reason.is_none() {
                                                    fallback_reason = Some(
                                                        "tampered or unverified indexed archive item"
                                                            .into(),
                                                    );
                                                }
                                            }
                                        }
                                    }

                                    let verified_seqs: BTreeSet<u64> =
                                        verified_by_seq.keys().copied().collect();
                                    let mut known_control_seqs = self
                                        .load_known_channel_control_seqs(cid)
                                        .unwrap_or_default();
                                    let ordered_items: Vec<(u64, u64)> = verified_by_seq
                                        .values()
                                        .map(|(m, _)| (m.seq, m.epoch))
                                        .collect();
                                    for win in ordered_items.windows(2) {
                                        let (s1, ep1) = win[0];
                                        let (s2, ep2) = win[1];
                                        let seq_gap = s2.saturating_sub(s1).saturating_sub(1);
                                        let ep_delta = ep2.saturating_sub(ep1);
                                        if seq_gap > 0 && seq_gap == ep_delta {
                                            for ctrl_seq in (s1 + 1)..s2 {
                                                known_control_seqs.insert(ctrl_seq);
                                            }
                                        }
                                    }
                                    let gaps = detect_scrollback_seq_gaps(
                                        &verified_seqs,
                                        &known_control_seqs,
                                        before_seq,
                                        after_seq,
                                    );
                                    if !gaps.is_empty() {
                                        need_shard_fallback = true;
                                        if fallback_reason.is_none() {
                                            fallback_reason = Some(
                                                "seq gap detected in Archive Indexer page".into(),
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    need_shard_fallback = true;
                                    fallback_reason =
                                        Some(format!("Archive Indexer malformed response: {err}"));
                                }
                            }
                        }
                        Ok(resp) => {
                            need_shard_fallback = true;
                            fallback_reason = Some(format!(
                                "Archive Indexer unavailable (HTTP {})",
                                resp.status
                            ));
                        }
                        Err(err) => {
                            need_shard_fallback = true;
                            fallback_reason = Some(format!("Archive Indexer error: {err}"));
                        }
                    }
                }
                Err(err) => {
                    need_shard_fallback = true;
                    fallback_reason = Some(format!("getChannelArchiveToken failed: {err}"));
                }
            }
        } else {
            need_shard_fallback = true;
            fallback_reason = Some("Archive Indexer not configured".into());
        }

        // Phase 2: Transparent per-era owner Space shard fallback.
        if need_shard_fallback {
            let mut target_eras: Vec<u64> = if let Some(filter_era) = era_id_filter {
                vec![filter_era]
            } else {
                let mut eras: Vec<u64> = keyring.eras.keys().copied().collect();
                if eras.is_empty() {
                    eras.push(state.era_id);
                }
                eras.sort_unstable();
                eras
            };
            let mut visited_eras: BTreeSet<u64> = BTreeSet::new();
            let mut era_link_read_failures = 0u32;
            while let Some(era_id) = target_eras.pop() {
                if !visited_eras.insert(era_id) {
                    continue;
                }
                let writers = self.list_channel_known_writers_impl(cid, generation, era_id)?;
                let mut collected_links = EraLinkCandidates::default();
                // A root recovered from an eraLink during this walk is only in memory so far.
                let read_secret = keyring.era_read_secret(era_id)?;
                for writer_did in &writers {
                    let Ok(shard) = self
                        .read_channel_era_owner_shard_parts(
                            writer_did,
                            cid,
                            generation,
                            era_id,
                            read_secret.as_ref(),
                        )
                        .await
                    else {
                        continue;
                    };
                    if let Some(error) = shard.era_link_error {
                        tracing::warn!(cid, writer_did = %writer_did, era_id, %error, "eraLink listing failed; older history may be missing from this page");
                        era_link_read_failures = era_link_read_failures.saturating_add(1);
                    }
                    let mut linked_eras = BTreeSet::new();
                    for link in shard.era_links {
                        if linked_eras.insert((link.generation, link.era_id)) {
                            collected_links.add(link.generation, link.era_id, link.ciphertext);
                        }
                    }
                    // Pre-fetch receipt & D-1 keys for shard items asynchronously.
                    for item in &shard.items {
                        if let Some(ref rcpt) = item.sequencer_receipt {
                            let rkey = (
                                rcpt.signed.payload.sequencer_did.clone(),
                                rcpt.signed.key_id.clone(),
                            );
                            if let std::collections::btree_map::Entry::Vacant(e) =
                                receipt_key_cache.entry(rkey)
                            {
                                let (seq_d, kid_d) = e.key();
                                if let Ok(sec1) = self
                                    .resolve_sequencer_receipt_key_sec1_async(
                                        &session_token,
                                        seq_d,
                                        kid_d,
                                    )
                                    .await
                                {
                                    e.insert(sec1);
                                }
                            }
                            let sdid = &rcpt.original_sender_attestation.sender_did;
                            if !d1_key_cache.contains_key(sdid) {
                                if let Ok(pairs) = self
                                    .verify_peer_device_keys_via_pds(&session_token, sdid)
                                    .await
                                {
                                    d1_key_cache.insert(sdid.clone(), pairs);
                                }
                            }
                        }
                    }
                    for item in &shard.items {
                        let Some(receipt) = item.sequencer_receipt.as_ref() else {
                            rejected_item_count = rejected_item_count.saturating_add(1);
                            continue;
                        };
                        let seq = receipt.signed.payload.seq;
                        if let Some(before) = before_seq {
                            if seq >= before {
                                continue;
                            }
                        }
                        if let Some(after) = after_seq {
                            if seq <= after {
                                continue;
                            }
                        }
                        let epoch = receipt.signed.payload.epoch;
                        let is_witness =
                            receipt.original_sender_attestation.sender_did != *writer_did;
                        if verified_by_seq
                            .get(&seq)
                            .is_some_and(|(existing, _)| !existing.is_witness || is_witness)
                        {
                            continue;
                        }
                        let Ok((_, epoch_key)) =
                            keyring.epoch_archive_key(mode, Some(era_id), epoch)
                        else {
                            continue;
                        };
                        let mut resolve_rcpt = |s: &str, k: &str| {
                            receipt_key_cache
                                .get(&(s.to_owned(), k.to_owned()))
                                .cloned()
                                .ok_or_else(|| {
                                    MLSError::Cryptography(format!("missing receipt key {s}#{k}"))
                                })
                        };
                        let mut verify_d1 =
                            |did: &str,
                             device_id: Option<&str>,
                             pubkey: &[u8; 32],
                             _issued_at_ms: i64| {
                                let matched = d1_key_cache.get(did).is_some_and(|ks| {
                                    ks.iter().any(|(dev, pk)| {
                                        device_id.is_none_or(|d| d == dev)
                                            && pk.as_slice() == pubkey.as_slice()
                                    })
                                });
                                if matched {
                                    Ok(())
                                } else {
                                    Err(MLSError::Cryptography(format!(
                                        "O12: D-1 device key rejected for {did}#{device_id:?}"
                                    )))
                                }
                            };
                        match verify_and_open_channel_archive_item(
                            cid,
                            generation,
                            &sequencer_did,
                            era_id,
                            epoch,
                            writer_did,
                            None,
                            is_witness,
                            None,
                            item,
                            &epoch_key,
                            &mut resolve_rcpt,
                            &mut verify_d1,
                        ) {
                            Ok(verified) => {
                                verified_by_seq
                                    .insert(verified.seq, (verified, item_issued_at_ms(item)));
                            }
                            Err(_) => {
                                rejected_item_count = rejected_item_count.saturating_add(1);
                            }
                        }
                    }
                }
                if !collected_links.is_empty() && era_id_filter.is_none() {
                    let before_eras: BTreeSet<u64> = keyring.eras.keys().copied().collect();
                    let recovered = keyring.walk_and_ingest_era_links(
                        cid,
                        generation,
                        &collected_links,
                        now_u64,
                    )?;
                    recovered_era_links =
                        recovered_era_links.saturating_add(recovered.len() as u32);
                    recovered_era_roots.extend(recovered);
                    for new_era in keyring.eras.keys() {
                        if !before_eras.contains(new_era) && !visited_eras.contains(new_era) {
                            target_eras.push(*new_era);
                        }
                    }
                }
            }
            if era_link_read_failures > 0 {
                let note = format!(
                    "older-history links unreadable on {era_link_read_failures} writer shard(s)"
                );
                fallback_reason = Some(match fallback_reason.take() {
                    Some(reason) => format!("{reason}; {note}"),
                    None => note,
                });
            }
        }

        // Merge the recovered roots into the latest keyring inside `write_tx` so concurrent era
        // rolls during HTTP never get overwritten.
        if !recovered_era_roots.is_empty() {
            self.require_db_mls()?.write_tx(|tx| {
                let mut current = load_keyring(tx, cid, generation)?;
                for (era, root) in &recovered_era_roots {
                    let already_known = current
                        .eras
                        .get(&era.era_id)
                        .is_some_and(|record| record.era_root_hex.is_some());
                    let Some(walked) = keyring.eras.get(&era.era_id) else {
                        continue;
                    };
                    if !already_known {
                        current.record_era_root(
                            generation,
                            *era,
                            root,
                            walked.opened_at.clone(),
                            walked.last_activity_local_ms,
                            true,
                        );
                    }
                }
                save_keyring(tx, cid, generation, &current, ts)
            })?;
        }

        let mut raw_messages: Vec<(VerifiedChannelArchiveMessage, i64)> =
            verified_by_seq.into_values().collect();
        // Sort newest-first for backward scrollback (`before_seq` or default), oldest-first for `after_seq`.
        if after_seq.is_some() && before_seq.is_none() {
            raw_messages.sort_by_key(|(m, _)| m.seq);
        } else {
            raw_messages.sort_by_key(|(m, _)| std::cmp::Reverse(m.seq));
        }
        if raw_messages.len() > clamped_limit as usize {
            raw_messages.truncate(clamped_limit as usize);
            has_more = true;
        }
        if next_before_seq.is_none() {
            next_before_seq = raw_messages.iter().map(|(m, _)| m.seq).min();
        }
        if next_after_seq.is_none() {
            next_after_seq = raw_messages.iter().map(|(m, _)| m.seq).max();
        }

        // Apply account deletions and the channel's post policy, as `restore` does.
        let messages: Vec<VerifiedChannelArchiveMessage> =
            self.require_db_mls()?.write_tx(|tx| {
                let is_channel = tx
                    .get_account_meta(&crate::security_policy::conversation_kind_key(cid))?
                    .is_some_and(|k| k == "channel");
                let stored_binding = crate::wasm_client_sync::stored_workspace_binding(tx, cid)?;
                let policy_ctx = if is_channel || stored_binding.is_some() {
                    let timeline = crate::wasm_client_sync::load_channel_role_timeline(tx, cid)?;
                    let fallback_policy = stored_binding
                        .map(|b| b.post_policy)
                        .unwrap_or(catbird_mls::metadata::ChannelPostPolicy::AllMembers);
                    let stored_roster = crate::wasm_client_sync::stored_roster(tx, cid)?;
                    Some((timeline, fallback_policy, stored_roster))
                } else {
                    None
                };

                let mut kept = Vec::with_capacity(raw_messages.len());
                for (msg, issued_at_ms) in raw_messages {
                    if hidden_by_account_deletion(tx, cid, &msg, issued_at_ms)? {
                        continue;
                    }
                    if let Some((ref timeline, fallback_policy, ref stored_roster)) = policy_ctx {
                        let fallback_role = catbird_mls::client::chat_wire::active_roster_role(
                            stored_roster.as_ref(),
                            &msg.sender_did,
                        );
                        if matches!(
                            timeline.evaluate_archived_post_at_seq(
                                &msg.sender_did,
                                msg.seq as i64,
                                fallback_policy,
                                fallback_role,
                            ),
                            catbird_mls::workspaces::PostPolicyCheckOutcome::Rejected { .. }
                        ) {
                            continue;
                        }
                    }

                    kept.push(msg);
                }
                Ok(kept)
            })?;
        for msg in &messages {
            if msg.is_witness {
                witness_recovered_count = witness_recovered_count.saturating_add(1);
            }
        }

        let source = match (indexer_succeeded, need_shard_fallback) {
            (true, false) => ChannelScrollbackSource::ArchiveIndexer,
            (true, true) => ChannelScrollbackSource::IndexerWithShardFallback,
            (false, _) => ChannelScrollbackSource::PerEraOwnerShards,
        };

        Ok(ChannelScrollbackPage {
            conversation_id: cid.to_owned(),
            generation,
            messages,
            source,
            next_before_seq,
            next_after_seq,
            has_more,
            rejected_item_count,
            fallback_reason,
            recovered_era_links,
            witness_recovered_count,
        })
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// `WasmMlsClient` `#[wasm_bindgen]` Wave 3 Channel Archive Methods
// ═══════════════════════════════════════════════════════════════════════════

#[wasm_bindgen]
impl WasmMlsClient {
    #[wasm_bindgen(js_name = getChannelEraState)]
    pub fn get_channel_era_state(&self, conversation_id: String) -> Result<JsValue, JsValue> {
        let dto = self
            .get_channel_era_state_impl(&conversation_id)
            .map_err(mls_to_js_err)?;
        to_js_val(&dto)
    }

    #[wasm_bindgen(js_name = setChannelHistoryVisibility)]
    pub fn set_channel_history_visibility(
        &self,
        conversation_id: String,
        visibility_js: JsValue,
    ) -> Result<(), JsValue> {
        let visibility: ChannelHistoryVisibilityDto = serde_wasm_bindgen::from_value(visibility_js)
            .map_err(|e| JsValue::from_str(&format!("invalid ChannelHistoryVisibilityDto: {e}")))?;
        self.set_channel_history_visibility_impl(&conversation_id, visibility)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = getChannelHistoryVisibility)]
    pub fn get_channel_history_visibility(
        &self,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        let vis = self
            .get_channel_history_visibility_impl(&conversation_id)
            .map_err(mls_to_js_err)?;
        to_js_val(&vis)
    }

    #[wasm_bindgen(js_name = setChannelArchiveIndexerConfig)]
    pub fn set_channel_archive_indexer_config(
        &self,
        conversation_id: String,
        archive_indexer_did: Option<String>,
        archive_indexer_endpoint: Option<String>,
    ) -> Result<(), JsValue> {
        self.set_channel_archive_indexer_config_impl(
            &conversation_id,
            archive_indexer_did,
            archive_indexer_endpoint,
        )
        .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = getChannelArchiveIndexerConfig)]
    pub fn get_channel_archive_indexer_config(
        &self,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        let cfg = self
            .get_channel_archive_indexer_config_impl(&conversation_id)
            .map_err(mls_to_js_err)?;
        to_js_val(&cfg)
    }

    #[wasm_bindgen(js_name = setChannelWriterSpaceEndpoint)]
    pub fn set_channel_writer_space_endpoint(
        &self,
        writer_did: String,
        endpoint: String,
        host_did: String,
    ) -> Result<(), JsValue> {
        self.set_channel_writer_space_endpoint_impl(&writer_did, &endpoint, &host_did)
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = recordChannelKnownWriter)]
    pub fn record_channel_known_writer(
        &self,
        conversation_id: String,
        generation: f64,
        era_id: f64,
        writer_did: String,
    ) -> Result<(), JsValue> {
        self.record_channel_known_writer_impl(
            &conversation_id,
            generation.max(0.0) as u64,
            era_id.max(0.0) as u64,
            &writer_did,
        )
        .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = listChannelKnownWriters)]
    pub fn list_channel_known_writers(
        &self,
        conversation_id: String,
        generation: f64,
        era_id: f64,
    ) -> Result<JsValue, JsValue> {
        let writers = self
            .list_channel_known_writers_impl(
                &conversation_id,
                generation.max(0.0) as u64,
                era_id.max(0.0) as u64,
            )
            .map_err(mls_to_js_err)?;
        to_js_val(&writers)
    }

    #[wasm_bindgen(js_name = verifyChannelEraCrossCheckMekId)]
    pub fn verify_channel_era_cross_check_mek_id(
        &self,
        conversation_id: String,
        epoch: f64,
        observed_mek_id: Vec<u8>,
    ) -> Result<bool, JsValue> {
        let arr: [u8; 12] = observed_mek_id
            .try_into()
            .map_err(|_| JsValue::from_str("observedMekId must be 12 bytes"))?;
        self.verify_channel_era_cross_check_mek_id_impl(
            &conversation_id,
            epoch.max(0.0) as u64,
            &arr,
        )
        .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = requestChannelEraRoll)]
    pub async fn request_channel_era_roll(
        &self,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        let dto = self
            .request_channel_era_roll_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&dto)
    }

    #[wasm_bindgen(js_name = getChannelArchiveToken)]
    pub async fn get_channel_archive_token(
        &self,
        conversation_id: String,
        generation: f64,
        archive_indexer_did: Option<String>,
    ) -> Result<JsValue, JsValue> {
        let tok = self
            .get_channel_archive_token_impl(
                &conversation_id,
                generation.max(0.0) as u64,
                archive_indexer_did.as_deref(),
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&tok)
    }

    #[wasm_bindgen(js_name = flushChannelArchiveV2)]
    pub async fn flush_channel_archive_v2(
        &self,
        conversation_id: String,
    ) -> Result<JsValue, JsValue> {
        let report = self
            .flush_channel_archive_v2_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&report)
    }

    #[wasm_bindgen(js_name = flushChannelKeyringToMailbox)]
    pub async fn flush_channel_keyring_to_mailbox(
        &self,
        conversation_id: String,
        force: bool,
    ) -> Result<u32, JsValue> {
        self.flush_channel_keyring_to_mailbox_impl(&conversation_id, force)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = restoreChannelKeyringFromMailbox)]
    pub async fn restore_channel_keyring_from_mailbox(
        &self,
        conversation_id: String,
    ) -> Result<u32, JsValue> {
        self.restore_channel_keyring_from_mailbox_impl(&conversation_id)
            .await
            .map_err(mls_to_js_err)
    }

    #[wasm_bindgen(js_name = fetchChannelScrollbackPage)]
    pub async fn fetch_channel_scrollback_page(
        &self,
        conversation_id: String,
        before_seq: Option<f64>,
        after_seq: Option<f64>,
        era_id: Option<f64>,
        limit: Option<u32>,
    ) -> Result<JsValue, JsValue> {
        let page = self
            .fetch_channel_scrollback_page_impl(
                &conversation_id,
                before_seq.map(|v| v.max(0.0) as u64),
                after_seq.map(|v| v.max(0.0) as u64),
                era_id.map(|v| v.max(0.0) as u64),
                limit,
            )
            .await
            .map_err(mls_to_js_err)?;
        to_js_val(&page)
    }
}

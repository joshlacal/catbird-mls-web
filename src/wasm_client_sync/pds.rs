//! DID document resolution, PDS CAR record proofs, and device key verification.

#[allow(unused_imports)]
use super::*;

const MAX_DID_DOCUMENT_BYTES: usize = 64 * 1024;
const DID_DOC_CACHE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const DID_DOC_CACHE_SOURCE: &str = "strict-v1";
const DECLARATION_COLLECTION: &str = "blue.catbird.chat.declaration";
const DECLARATION_RKEY: &str = "self";
struct VerifiedPdsDeviceRecords {
    pds_endpoint: String,
    atproto_key: Option<atproto_spaces::tokens::SpaceVerifyingKey>,
    allow_test_fallback: bool,
    entries: Vec<(String, Vec<u8>, Value)>,
    enrolled_map: BTreeMap<String, Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WasmDidDocCacheMeta {
    source: String,
    fetched_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    atproto_key: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WasmProvenDeclaration {
    delivery_service: Option<String>,
    rev: String,
    proven_at_ms: i64,
}

#[derive(Deserialize)]
struct WasmDeclarationRecord {
    #[serde(rename = "$type")]
    record_type: Option<String>,
    #[serde(rename = "deliveryService")]
    delivery_service: Option<String>,
    #[serde(rename = "allowIncoming")]
    allow_incoming: Option<String>,
    #[serde(rename = "protocolVersion")]
    protocol_version: Option<String>,
    #[serde(rename = "createdAt")]
    created_at: Option<String>,
}

enum DeclarationReadError {
    Unreachable(MLSError),
    Invalid(MLSError),
}

fn did_doc_cache_key(did: &str) -> String {
    format!("did_doc:{did}")
}

fn did_doc_meta_key(did: &str) -> String {
    format!("did_doc_meta:{did}")
}

fn did_identity_changed_key(did: &str) -> String {
    format!("did_identity_changed:{did}")
}

fn atproto_key_multibase(doc: &Value, did: &str) -> Option<String> {
    let full_id = format!("{did}#atproto");
    doc.get("verificationMethod")?
        .as_array()?
        .iter()
        .find(|method| {
            matches!(
                method.get("id").and_then(Value::as_str),
                Some(id) if id == "#atproto" || id == full_id
            )
        })?
        .get("publicKeyMultibase")?
        .as_str()
        .map(str::to_owned)
}

fn declared_delivery_service(record_dagcbor: &[u8]) -> Result<String, MLSError> {
    let record: WasmDeclarationRecord = serde_ipld_dagcbor::from_slice(record_dagcbor)
        .map_err(|e| MLSError::Cryptography(format!("chat.declaration record: {e}")))?;
    if record.record_type.as_deref() != Some(DECLARATION_COLLECTION) {
        return Err(MLSError::Cryptography(
            "chat.declaration record has the wrong $type".into(),
        ));
    }
    if !matches!(
        record.allow_incoming.as_deref(),
        Some("all" | "none" | "following")
    ) || !matches!(record.protocol_version.as_deref(), Some("1" | "2"))
        || !record
            .created_at
            .as_deref()
            .is_some_and(|at| chrono::DateTime::parse_from_rfc3339(at).is_ok())
    {
        return Err(MLSError::Cryptography(
            "chat.declaration lacks required policy, protocol version or timestamp".into(),
        ));
    }
    let declared = record
        .delivery_service
        .map(|did| did.trim().to_owned())
        .filter(|did| !did.is_empty())
        .ok_or_else(|| {
            MLSError::Cryptography("chat.declaration names no delivery service".into())
        })?;
    catbird_mls::client::did_url::did_document_url(&declared).map_err(|e| {
        MLSError::Cryptography(format!(
            "chat.declaration delivery service is not a valid DID: {e}"
        ))
    })?;
    if declared.contains('#') {
        return Err(MLSError::Cryptography(
            "chat.declaration delivery service must be a bare DID".into(),
        ));
    }
    Ok(declared)
}

impl WasmMlsClient {
    pub(crate) async fn resolve_did_document(
        &self,
        _session_token: &str,
        did: &str,
    ) -> Result<Option<Vec<u8>>, MLSError> {
        let clean_did = catbird_mls::client::did_url::bare_did(did);
        let url = catbird_mls::client::did_url::did_document_url(clean_did)
            .map_err(MLSError::invalid_input)?;
        let failure = match send_bounded_http_typed(
            self.http.get(&url),
            MAX_DID_DOCUMENT_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        {
            Err(BoundedHttpError::BodyTooLarge { .. }) => {
                return Err(MLSError::Cryptography(format!(
                    "DID document for `{clean_did}` exceeds {MAX_DID_DOCUMENT_BYTES} bytes"
                )));
            }
            Err(BoundedHttpError::Redirected { .. }) => {
                return Err(MLSError::Cryptography(format!(
                    "DID document fetch for `{clean_did}` was redirected; redirects are refused"
                )));
            }
            Ok(out) if !crate::security_policy::endpoints_match(&out.final_url, &url) => {
                return Err(MLSError::Cryptography(format!(
                    "DID document fetch for `{clean_did}` was redirected; redirects are refused"
                )));
            }
            Ok(out) if out.status == 200 => {
                let body = out.body;
                if body.len() > MAX_DID_DOCUMENT_BYTES {
                    return Err(MLSError::Cryptography(format!(
                        "DID document for `{clean_did}` exceeds {MAX_DID_DOCUMENT_BYTES} bytes"
                    )));
                }
                let doc_bytes = chat_wire::extract_did_doc_from_resolve_response(&body)?;
                let doc: Value = serde_json::from_slice(&doc_bytes).map_err(|e| {
                    MLSError::Cryptography(format!(
                        "invalid DID document JSON for `{clean_did}`: {e}"
                    ))
                })?;
                if doc.get("id").and_then(Value::as_str) != Some(clean_did) {
                    return Err(MLSError::Cryptography(format!(
                        "resolved DID document id {:?} does not match expected `{clean_did}`",
                        doc.get("id")
                    )));
                }
                let doc_text = std::str::from_utf8(&doc_bytes)
                    .map_err(|_| MLSError::Cryptography("DID document is not UTF-8".into()))?;
                let current_atproto_key = atproto_key_multibase(&doc, clean_did);
                let now = now_ms();
                let db = self.require_db_mls()?;
                let backend = db.backend();
                let cache_fresh_and_unchanged = backend
                    .get_account_meta(&did_doc_cache_key(clean_did))?
                    .as_deref()
                    == Some(doc_text)
                    && backend
                        .get_account_meta(&did_doc_meta_key(clean_did))?
                        .and_then(|raw| serde_json::from_str::<WasmDidDocCacheMeta>(&raw).ok())
                        .is_some_and(|m| {
                            m.source == DID_DOC_CACHE_SOURCE
                                && m.atproto_key == current_atproto_key
                                && (0..60_000).contains(&now.saturating_sub(m.fetched_at_ms))
                        });
                if !cache_fresh_and_unchanged {
                    let meta = WasmDidDocCacheMeta {
                        source: DID_DOC_CACHE_SOURCE.to_owned(),
                        fetched_at_ms: now,
                        atproto_key: current_atproto_key.clone(),
                    };
                    let meta_json = serde_json::to_string(&meta).map_err(|e| {
                        MLSError::Internal(format!("serialize DID document cache meta: {e}"))
                    })?;
                    let mut identity_changed = false;
                    db.write_tx(|tx| {
                        let previous = tx
                            .get_account_meta(&did_doc_meta_key(clean_did))?
                            .and_then(|raw| serde_json::from_str::<WasmDidDocCacheMeta>(&raw).ok())
                            .filter(|meta| meta.source == DID_DOC_CACHE_SOURCE)
                            .and_then(|meta| meta.atproto_key);
                        if previous.is_some() && previous != current_atproto_key {
                            tx.put_account_meta(&did_identity_changed_key(clean_did), "1", now)?;
                            identity_changed = true;
                        }
                        tx.put_account_meta(&did_doc_cache_key(clean_did), doc_text, now)?;
                        tx.put_account_meta(&did_doc_meta_key(clean_did), &meta_json, now)
                    })?;
                    if identity_changed {
                        self.notify_platform_change(
                            catbird_mls::client::traits::PlatformChangeEvent::PeerIdentityKeyChanged {
                                peer_did: clean_did.to_owned(),
                            },
                        );
                    }
                }
                return Ok(Some(doc_bytes));
            }
            Ok(out) if (300..400).contains(&out.status) => {
                return Err(MLSError::Cryptography(format!(
                    "DID document fetch for `{clean_did}` was redirected (HTTP {}); redirects are refused",
                    out.status
                )));
            }
            Ok(out) => MLSError::Internal(format!(
                "DID document fetch for `{clean_did}` failed with HTTP {}",
                out.status
            )),
            Err(error) => MLSError::Internal(format!(
                "DID document fetch for `{clean_did}` failed: {error}"
            )),
        };

        if let Some(cached) = self.fresh_cached_did_document(clean_did)? {
            return Ok(Some(cached));
        }
        Err(failure)
    }

    pub(crate) fn fresh_cached_did_document(&self, did: &str) -> Result<Option<Vec<u8>>, MLSError> {
        let clean_did = catbird_mls::client::did_url::bare_did(did);
        let backend = self.require_db_mls()?.backend();
        let cached = backend.get_account_meta(&did_doc_cache_key(clean_did))?;
        let meta = backend.get_account_meta(&did_doc_meta_key(clean_did))?;
        if let (Some(cached), Some(meta)) = (cached, meta) {
            if let Ok(meta) = serde_json::from_str::<WasmDidDocCacheMeta>(&meta) {
                let age = now_ms().saturating_sub(meta.fetched_at_ms);
                if meta.source == DID_DOC_CACHE_SOURCE && (0..=DID_DOC_CACHE_TTL_MS).contains(&age)
                {
                    return Ok(Some(cached.into_bytes()));
                }
            }
        }
        Ok(None)
    }

    pub(crate) fn observe_pds_repo_rev_floor_wasm(
        &self,
        did: &str,
        commit_rev: &str,
        context: &str,
    ) -> Result<(), MLSError> {
        if !catbird_mls::labyrinth::repo_proof::is_valid_tid(commit_rev) {
            return Err(MLSError::Cryptography(format!(
                "invalid ATProto commit rev TID `{commit_rev}` for `{context}`"
            )));
        }
        let db = self.require_db_mls()?;
        let meta_key = format!("pds_repo_rev_floor:{did}");
        if let Some(existing) = db.backend().get_account_meta(&meta_key)? {
            if !catbird_mls::labyrinth::repo_proof::is_valid_tid(&existing) {
                return Err(MLSError::Cryptography(format!(
                    "corrupt pinned repository commit rev floor for `{did}`"
                )));
            }
            if commit_rev < existing.as_str() {
                return Err(MLSError::Cryptography(format!(
                    "PDS repo rev rollback for `{context}`: `{commit_rev}` < `{existing}`"
                )));
            }
            if commit_rev == existing.as_str() {
                return Ok(());
            }
        }
        db.write_tx(|tx| {
            if let Some(existing) = tx.get_account_meta(&meta_key)? {
                if !catbird_mls::labyrinth::repo_proof::is_valid_tid(&existing) {
                    return Err(MLSError::Cryptography(format!(
                        "corrupt pinned repository commit rev floor for `{did}`"
                    )));
                }
                if commit_rev < existing.as_str() {
                    return Err(MLSError::Cryptography(format!(
                        "PDS repo rev rollback for `{context}`: `{commit_rev}` < `{existing}`"
                    )));
                }
                if commit_rev > existing.as_str() {
                    tx.put_account_meta(&meta_key, commit_rev, now_ms())?;
                }
            } else {
                tx.put_account_meta(&meta_key, commit_rev, now_ms())?;
            }
            Ok(())
        })
    }

    async fn verify_pds_record_car_proof_wasm(
        &self,
        pds_endpoint: &str,
        did: &str,
        collection: &str,
        rkey: &str,
        record_entry: &Value,
        atproto_key: &atproto_spaces::tokens::SpaceVerifyingKey,
    ) -> Result<(), MLSError> {
        let expected_uri = format!("at://{did}/{collection}/{rkey}");
        let expected_cid = record_entry["cid"]
            .as_str()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| {
                MLSError::Cryptography(format!("I4 missing record CID for `{expected_uri}`"))
            })?;
        let record_val = record_entry.get("value").ok_or_else(|| {
            MLSError::Cryptography(format!("I4 missing record value for `{expected_uri}`"))
        })?;
        let inline_proof = record_entry.get("proof").and_then(|p| {
            p.as_str()
                .or_else(|| p.get("$bytes").and_then(Value::as_str))
        });
        let max_car_bytes = if matches!(
            collection,
            deletion_authority::DEVICE_RECORD_COLLECTION
                | deletion_authority::DEVICE_REVOCATION_COLLECTION
        ) {
            deletion_authority::MAX_REVOCATION_PROOF_BYTES
        } else {
            catbird_mls::labyrinth::repo_proof::MAX_CAR_ARCHIVE_BYTES
        };
        let car_bytes = if let Some(b64) = inline_proof {
            if b64.len() > max_car_bytes.saturating_mul(2) {
                return Err(MLSError::Cryptography(format!(
                    "I4 inline CAR proof exceeds {max_car_bytes}-byte ceiling for `{expected_uri}`"
                )));
            }
            STANDARD
                .decode(b64)
                .or_else(|_| STANDARD_NO_PAD.decode(b64))
                .map_err(|e| {
                    MLSError::Cryptography(format!(
                        "I4 inline CAR proof base64 decode failed for `{expected_uri}`: {e}"
                    ))
                })?
        } else {
            self.fetch_pds_record_car_wasm(pds_endpoint, did, collection, rkey, max_car_bytes)
                .await
                .map_err(|e| MLSError::Cryptography(format!("I4 {e}")))?
        };
        if car_bytes.is_empty() || car_bytes.len() > max_car_bytes {
            return Err(MLSError::Cryptography(format!(
                "I4 CAR proof for `{expected_uri}` has invalid length {} (limit {max_car_bytes})",
                car_bytes.len()
            )));
        }
        let (_, commit_rev) =
            catbird_mls::labyrinth::repo_proof::verify_car_record_json_match_with_rev(
                &car_bytes,
                did,
                collection,
                rkey,
                Some(expected_cid),
                record_val,
                atproto_key,
            )
            .map_err(|e| {
                MLSError::Cryptography(format!(
                    "I4 CARv1 repo proof failed for `{expected_uri}`: {e}"
                ))
            })?;
        self.observe_pds_repo_rev_floor_wasm(did, &commit_rev, &expected_uri)?;
        Ok(())
    }

    pub(crate) async fn fetch_pds_record_car_wasm(
        &self,
        pds_endpoint: &str,
        did: &str,
        collection: &str,
        rkey: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, MLSError> {
        let proof_url = format!(
            "{}/xrpc/com.atproto.sync.getRecord?did={}&collection={}&rkey={}",
            pds_endpoint.trim_end_matches('/'),
            chat_wire::urlencode_form_component(did),
            chat_wire::urlencode_form_component(collection),
            chat_wire::urlencode_form_component(rkey),
        );
        let out = send_bounded_http_typed(
            self.http.get(&proof_url),
            max_bytes,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| match e {
            BoundedHttpError::BodyTooLarge { .. } => MLSError::Cryptography(format!(
                "sync.getRecord(at://{did}/{collection}/{rkey}) exceeded {max_bytes}-byte ceiling"
            )),
            BoundedHttpError::Redirected { .. } => MLSError::Cryptography(format!(
                "sync.getRecord(at://{did}/{collection}/{rkey}) was redirected; redirects are refused"
            )),
            other => MLSError::Internal(format!(
                "sync.getRecord(at://{did}/{collection}/{rkey}) failed: {other}"
            )),
        })?;
        if !(200..300).contains(&out.status) {
            return Err(MLSError::Cryptography(format!(
                "sync.getRecord(at://{did}/{collection}/{rkey}) failed with HTTP {}",
                out.status
            )));
        }
        let bytes = out.body;
        if bytes.is_empty() || bytes.len() > max_bytes {
            return Err(MLSError::Cryptography(format!(
                "sync.getRecord(at://{did}/{collection}/{rkey}) size {} out of bounds (limit {max_bytes})",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    pub(crate) async fn publish_self_deletion_revocation_wasm(
        &self,
        session: &SyncSessionContext<'_>,
        op_hex: &str,
        created_at: chrono::DateTime<chrono::Utc>,
        write_signed_at: chrono::DateTime<chrono::Utc>,
        signer_pk: &[u8; 32],
    ) -> Result<(), MLSError> {
        let SyncSessionContext {
            session_token,
            canonical_dev_id: own_device_id,
            signer,
            ..
        } = *session;
        let created_at_str = created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let reason = format!(
            "{}{op_hex}",
            deletion_authority::DELETE_ACCOUNT_DATA_REVOCATION_REASON_PREFIX
        );
        let create_body = chat_wire::build_pds_device_revocation_create_record_body_at(
            &self.account_did,
            own_device_id,
            own_device_id,
            &created_at_str,
            signer,
            Some(&reason),
        )?;
        let (status, resp_body) = self
            .pds_post_json(
                session_token,
                "/xrpc/com.atproto.repo.createRecord",
                create_body,
            )
            .await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        if matches!(status, 400 | 409 | 500) {
            let get_path = format!(
                "/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
                chat_wire::urlencode_form_component(&self.account_did),
                chat_wire::urlencode_form_component(
                    deletion_authority::DEVICE_REVOCATION_COLLECTION
                ),
                chat_wire::urlencode_form_component(own_device_id),
            );
            let (get_status, _, bytes) = self.pds_get(session_token, &get_path).await?;
            if get_status == 200 {
                let parsed: Value = serde_json::from_slice(&bytes).map_err(|e| {
                    MLSError::Cryptography(format!(
                        "parse existing PDS deviceRevocation/{own_device_id} getRecord JSON: {e}"
                    ))
                })?;
                if let Some(existing_val) = parsed.get("value") {
                    if deletion_authority::verify_self_deletion_revocation_json(
                        &self.account_did,
                        own_device_id,
                        op_hex,
                        write_signed_at,
                        signer_pk,
                        existing_val,
                    ) {
                        return Ok(());
                    }
                    return Err(MLSError::InvalidState(format!(
                        "EnrollmentPdsRecordConflict:{}/{own_device_id}",
                        deletion_authority::DEVICE_REVOCATION_COLLECTION
                    )));
                }
            }
        }
        Err(MLSError::Internal(format!(
            "POST com.atproto.repo.createRecord deviceRevocation failed with HTTP {status}: {}",
            String::from_utf8_lossy(&resp_body)
        )))
    }

    pub(crate) fn is_pds_repo_tombstone_response(status: u16, body: &[u8]) -> bool {
        if !matches!(status, 400 | 404) {
            return false;
        }
        serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
            .is_some_and(|code| matches!(code.as_str(), "RepoNotFound" | "RepoTakendown"))
    }

    pub(crate) async fn paginate_pds_collection_or_tombstone_wasm(
        &self,
        pds_endpoint: &str,
        did: &str,
        collection: &str,
        allow_404_empty: bool,
    ) -> Result<Option<Vec<Value>>, MLSError> {
        let mut all_records = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors = std::collections::BTreeSet::new();
        let base = pds_endpoint.trim_end_matches('/');
        for page_idx in 0..chat_wire::MAX_PDS_LIST_RECORDS_PAGES {
            let mut list_url = format!(
                "{base}/xrpc/com.atproto.repo.listRecords?repo={}&collection={}&limit=100",
                chat_wire::urlencode_form_component(did),
                chat_wire::urlencode_form_component(collection),
            );
            if let Some(ref c) = cursor {
                list_url.push_str(&format!(
                    "&cursor={}",
                    chat_wire::urlencode_form_component(c)
                ));
            }
            let out = send_bounded_http_typed(
                self.http.get(&list_url),
                crate::security_policy::MAX_PDS_LIST_RECORDS_PAGE_BYTES,
                crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
                crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
            )
            .await
            .map_err(|e| match e {
                BoundedHttpError::BodyTooLarge { limit } => MLSError::Cryptography(format!(
                    "I4 PDS listRecords({did}, {collection}) exceeded {limit}-byte page ceiling"
                )),
                BoundedHttpError::Redirected { .. } => MLSError::Cryptography(format!(
                    "I4 PDS listRecords({did}, {collection}) was redirected; redirects are refused"
                )),
                other => MLSError::Internal(format!(
                    "I4 PDS listRecords({did}, {collection}) failed: {other}"
                )),
            })?;
            let status = out.status;
            if status >= 400 {
                let err_body = out.body;
                if page_idx == 0 && Self::is_pds_repo_tombstone_response(status, &err_body) {
                    return Ok(None);
                }
                if page_idx == 0 && allow_404_empty && status == 404 {
                    return Ok(Some(Vec::new()));
                }
                return Err(MLSError::insufficient_permissions(format!(
                    "I4: PDS listRecords({did}, {collection}) returned HTTP {status}"
                )));
            }
            let body = out.body;
            let parsed_list: Value = serde_json::from_slice(&body).map_err(|e| {
                MLSError::Cryptography(format!(
                    "I4 listRecords({did}, {collection}) JSON parse failed: {e}"
                ))
            })?;
            let page_records = parsed_list
                .get("records")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    MLSError::Cryptography(format!(
                        "I4 listRecords({did}, {collection}) missing records array"
                    ))
                })?;
            all_records.extend(page_records.iter().cloned());
            if all_records.len() > chat_wire::MAX_PDS_LIST_RECORDS_ITEMS {
                return Err(MLSError::Cryptography(format!(
                    "I4 PDS listRecords({did}, {collection}) exceeded {} record ceiling",
                    chat_wire::MAX_PDS_LIST_RECORDS_ITEMS
                )));
            }
            match parsed_list
                .get("cursor")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                None => break,
                Some(next) => {
                    if page_records.is_empty() || !seen_cursors.insert(next.to_owned()) {
                        return Err(MLSError::Cryptography(format!(
                            "I4 PDS listRecords({did}, {collection}) repeated/stalled cursor"
                        )));
                    }
                    if page_idx + 1 == chat_wire::MAX_PDS_LIST_RECORDS_PAGES {
                        return Err(MLSError::Cryptography(format!(
                            "I4 PDS listRecords({did}, {collection}) truncated past {} pages",
                            chat_wire::MAX_PDS_LIST_RECORDS_PAGES
                        )));
                    }
                    cursor = Some(next.to_owned());
                }
            }
        }
        Ok(Some(all_records))
    }

    pub(crate) async fn paginate_pds_collection_wasm(
        &self,
        pds_endpoint: &str,
        did: &str,
        collection: &str,
        allow_404_empty: bool,
    ) -> Result<Vec<Value>, MLSError> {
        match self
            .paginate_pds_collection_or_tombstone_wasm(
                pds_endpoint,
                did,
                collection,
                allow_404_empty,
            )
            .await?
        {
            Some(records) => Ok(records),
            None => Err(MLSError::insufficient_permissions(format!(
                "I4: PDS listRecords({did}, {collection}) returned repo tombstone"
            ))),
        }
    }

    async fn fetch_verified_pds_device_entries_or_tombstone_via_pds(
        &self,
        session_token: &str,
        did: &str,
    ) -> Result<(Option<VerifiedPdsDeviceRecords>, bool), MLSError> {
        let require_repo_proof = did != self.account_did;
        let resolved_doc = self
            .resolve_did_document(session_token, did)
            .await?
            .ok_or_else(|| {
                MLSError::Cryptography(format!("I4 missing DID document for `{did}`"))
            })?;
        let parsed_doc = atproto_spaces::did_resolver::DidDocument::parse_json(did, &resolved_doc)
            .map_err(|e| {
                MLSError::Cryptography(format!("I4 malformed DID document for `{did}`: {e}"))
            })?;
        let pds_endpoint = parsed_doc
            .pds_endpoint()
            .map_err(|e| {
                MLSError::Cryptography(format!(
                    "I4 missing PDS service in DID document for `{did}`: {e}"
                ))
            })?
            .to_owned();
        let atproto_key = parsed_doc.atproto_key;
        #[cfg(not(test))]
        if atproto_key.is_none() {
            return Err(MLSError::Cryptography(format!(
                "I4 missing #atproto repository signing key in DID document for `{did}`"
            )));
        }
        let allow_test_fallback = cfg!(test) && atproto_key.is_none();
        let raw_device_records = match self
            .paginate_pds_collection_or_tombstone_wasm(
                &pds_endpoint,
                did,
                "blue.catbird.chat.device",
                false,
            )
            .await?
        {
            Some(records) => records,
            None => return Ok((None, true)),
        };
        let entries = chat_wire::parse_pds_device_entries(did, &raw_device_records);
        if entries.is_empty() {
            return Ok((None, false));
        }
        if require_repo_proof || cfg!(not(test)) || atproto_key.is_some() {
            let Some(ref key) = atproto_key else {
                return Err(MLSError::Cryptography(format!(
                    "I4 missing #atproto repository signing key in DID document for `{did}`"
                )));
            };
            for (device_id, _, record_entry) in &entries {
                self.verify_pds_record_car_proof_wasm(
                    &pds_endpoint,
                    did,
                    "blue.catbird.chat.device",
                    device_id,
                    record_entry,
                    key,
                )
                .await?;
            }
        }
        let mut enrolled_map = BTreeMap::new();
        for (device_id, pk, _) in &entries {
            enrolled_map.insert(device_id.clone(), pk.clone());
        }
        Ok((
            Some(VerifiedPdsDeviceRecords {
                pds_endpoint,
                atproto_key,
                allow_test_fallback,
                entries,
                enrolled_map,
            }),
            false,
        ))
    }

    /// Return the CAR-proof-verified `device_id -> signature_public_key` map for all of this
    /// account's `blue.catbird.chat.device` records on its PDS, including already-revoked devices.
    pub(crate) async fn fetch_verified_own_pds_device_keys(
        &self,
        session_token: &str,
    ) -> Result<BTreeMap<String, Vec<u8>>, MLSError> {
        match self
            .fetch_verified_pds_device_entries_or_tombstone_via_pds(
                session_token,
                &self.account_did,
            )
            .await?
        {
            (Some(verified), _) => Ok(verified.enrolled_map),
            (None, _) => Err(MLSError::Cryptography(format!(
                "I4: zero valid blue.catbird.chat.device records on PDS for `{}`",
                self.account_did
            ))),
        }
    }

    pub(crate) async fn fetch_pds_device_and_revocation_keys_or_tombstone_via_pds(
        &self,
        session_token: &str,
        did: &str,
        persist: bool,
    ) -> Result<(Option<(Vec<(String, Vec<u8>)>, Vec<([u8; 32], u64)>)>, bool), MLSError> {
        let require_repo_proof = did != self.account_did;
        let (verified, tombstoned) = self
            .fetch_verified_pds_device_entries_or_tombstone_via_pds(session_token, did)
            .await?;
        let Some(VerifiedPdsDeviceRecords {
            pds_endpoint,
            atproto_key,
            allow_test_fallback,
            entries,
            enrolled_map,
        }) = verified
        else {
            return Ok((None, tombstoned));
        };
        let raw_revocation_records = self
            .paginate_pds_collection_or_tombstone_wasm(
                &pds_endpoint,
                did,
                "blue.catbird.chat.deviceRevocation",
                !require_repo_proof || allow_test_fallback,
            )
            .await?;
        let Some(raw_revocation_records) = raw_revocation_records else {
            return Ok((None, true));
        };
        let revocation_prefix = format!("at://{did}/blue.catbird.chat.deviceRevocation/");
        let mut revoked_times = BTreeMap::<String, u64>::new();
        for rev_entry in &raw_revocation_records {
            let Some(uri) = rev_entry.get("uri").and_then(Value::as_str) else {
                continue;
            };
            let Some(rkey) = uri
                .strip_prefix(&revocation_prefix)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains('/'))
            else {
                continue;
            };
            let Some(record_val) = rev_entry.get("value") else {
                return Err(MLSError::Cryptography(format!(
                    "I4 missing value on `{uri}`"
                )));
            };
            let repo_proven = require_repo_proof || cfg!(not(test)) || atproto_key.is_some();
            if repo_proven {
                let Some(ref key) = atproto_key else {
                    return Err(MLSError::Cryptography(format!(
                        "I4 missing #atproto key for `{did}`"
                    )));
                };
                self.verify_pds_record_car_proof_wasm(
                    &pds_endpoint,
                    did,
                    "blue.catbird.chat.deviceRevocation",
                    rkey,
                    rev_entry,
                    key,
                )
                .await?;
            }
            let target_id = chat_wire::verify_pds_device_revocation_record(
                did,
                rkey,
                record_val,
                &enrolled_map,
            )?;
            let parsed_revoked_ms = record_val["createdAt"]
                .as_str()
                .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                .map(|value| value.timestamp_millis());
            if repo_proven {
                let revoked_at_ms = parsed_revoked_ms.ok_or_else(|| {
                    MLSError::Cryptography("I4 verified revocation has invalid createdAt".into())
                })?;
                let self_op_id = record_val["actorDeviceId"]
                    .as_str()
                    .filter(|actor| *actor == target_id.as_str())
                    .and_then(|_| record_val["reason"].as_str())
                    .and_then(|r| {
                        r.strip_prefix(
                            deletion_authority::DELETE_ACCOUNT_DATA_REVOCATION_REASON_PREFIX,
                        )
                    })
                    .filter(|op| {
                        op.len() == 32
                            && op
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    });
                let key = deletion_authority::verified_device_revocation_key(did, &target_id);
                let self_op_key =
                    deletion_authority::verified_device_revocation_self_op_key(did, &target_id);
                let ts = now_ms();
                self.require_db_mls()?.write_tx(|tx| {
                    let old_earliest = tx
                        .get_account_meta(&key)?
                        .and_then(|raw| raw.parse::<i64>().ok());
                    let existing_self_op = tx.get_account_meta(&self_op_key)?;
                    let earliest = old_earliest.map_or(revoked_at_ms, |old| old.min(revoked_at_ms));
                    tx.put_account_meta(&key, &earliest.to_string(), ts)?;
                    if let Some(op) = self_op_id {
                        let should_store = old_earliest.is_none()
                            || old_earliest.is_some_and(|old| revoked_at_ms < old)
                            || (old_earliest == Some(revoked_at_ms)
                                && existing_self_op.as_deref() == Some(op));
                        if should_store {
                            tx.put_account_meta(&self_op_key, op, ts)?;
                        }
                    } else if old_earliest.is_none_or(|old| revoked_at_ms <= old) {
                        tx.delete_account_meta(&self_op_key)?;
                    }
                    Ok(())
                })?;
            }
            let raw_at_u64 = parsed_revoked_ms
                .and_then(|ms| u64::try_from(ms.max(1)).ok())
                .unwrap_or(1);
            let archive_bound_u64 = if deletion_authority::is_valid_self_deletion_revocation_record(
                record_val, &target_id,
            ) {
                deletion_authority::self_deletion_archive_revocation_bound_ms(raw_at_u64)
            } else {
                raw_at_u64
            };
            revoked_times
                .entry(target_id)
                .and_modify(|prev| *prev = (*prev).min(archive_bound_u64))
                .or_insert(archive_bound_u64);
        }
        let mut pairs = Vec::new();
        let mut revoked_pairs = Vec::new();
        for (device_id, pk, _) in entries {
            if let Some(&at_ms) = revoked_times.get(&device_id) {
                if let Ok(key) = <[u8; 32]>::try_from(pk.as_slice()) {
                    revoked_pairs.push((key, at_ms));
                }
            } else {
                pairs.push((device_id, pk));
            }
        }
        if pairs.is_empty() {
            self.pds_device_key_cache.borrow_mut().remove(did);
        } else {
            let mut cache = self.pds_device_key_cache.borrow_mut();
            if cache.len() >= 256 && !cache.contains_key(did) {
                cache.clear();
            }
            cache.insert(
                did.to_owned(),
                crate::wasm_client::CachedPdsDeviceKeys {
                    pairs: pairs.clone(),
                    verified_at_ms: now_ms(),
                },
            );
        }
        if persist && !pairs.is_empty() {
            let cached_json = serde_json::to_string(
                &pairs
                    .iter()
                    .map(|(dev_id, pk)| {
                        json!({
                            "did": did,
                            "deviceId": dev_id,
                            "signaturePublicKey": STANDARD.encode(pk),
                        })
                    })
                    .collect::<Vec<_>>(),
            )
            .map_err(|e| MLSError::Internal(e.to_string()))?;
            self.require_db_mls()?.write_tx(|tx| {
                tx.put_account_meta(
                    &format!("authorized_device_keys:{did}"),
                    &cached_json,
                    now_ms(),
                )
            })?;
        }
        Ok((Some((pairs, revoked_pairs)), false))
    }

    async fn fetch_pds_device_and_revocation_keys_via_pds(
        &self,
        session_token: &str,
        did: &str,
        persist: bool,
    ) -> Result<(Vec<(String, Vec<u8>)>, Vec<([u8; 32], u64)>), MLSError> {
        match self
            .fetch_pds_device_and_revocation_keys_or_tombstone_via_pds(session_token, did, persist)
            .await
        {
            Ok((Some(found), _)) => Ok(found),
            Ok((None, _)) => {
                self.pds_device_key_cache.borrow_mut().remove(did);
                Err(MLSError::insufficient_permissions(format!(
                    "I4: zero valid blue.catbird.chat.device records on PDS for `{did}`"
                )))
            }
            Err(err) => {
                self.pds_device_key_cache.borrow_mut().remove(did);
                Err(err)
            }
        }
    }

    pub(super) async fn fetch_peer_device_keys_via_pds(
        &self,
        session_token: &str,
        did: &str,
        persist: bool,
    ) -> Result<Vec<(String, Vec<u8>)>, MLSError> {
        let (pairs, _) = self
            .fetch_pds_device_and_revocation_keys_via_pds(session_token, did, persist)
            .await?;
        if pairs.is_empty() {
            return Err(MLSError::insufficient_permissions(format!(
                "I4: all blue.catbird.chat.device records on PDS for `{did}` are revoked"
            )));
        }
        Ok(pairs)
    }

    pub(crate) async fn fetch_verified_peer_pds_devices_and_revoked(
        &self,
        session_token: &str,
        did: &str,
    ) -> Result<(Vec<(String, Vec<u8>)>, Vec<([u8; 32], u64)>), MLSError> {
        self.fetch_pds_device_and_revocation_keys_via_pds(session_token, did, true)
            .await
    }

    pub(crate) async fn verify_peer_device_keys_via_pds(
        &self,
        session_token: &str,
        did: &str,
    ) -> Result<Vec<(String, Vec<u8>)>, MLSError> {
        self.fetch_peer_device_keys_via_pds(session_token, did, true)
            .await
    }

    async fn read_proven_declaration(
        &self,
        session_token: &str,
        did: &str,
    ) -> Result<(Option<String>, String), DeclarationReadError> {
        let doc_bytes = self
            .resolve_did_document(session_token, did)
            .await
            .map_err(DeclarationReadError::Invalid)?
            .ok_or_else(|| {
                DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                    "no DID document for `{did}`"
                )))
            })?;
        let doc = atproto_spaces::did_resolver::DidDocument::parse_json(did, &doc_bytes).map_err(
            |e| {
                DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                    "malformed DID document for `{did}`: {e}"
                )))
            },
        )?;
        let pds = doc
            .pds_endpoint()
            .map_err(|e| {
                DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                    "no PDS service in the DID document of `{did}`: {e}"
                )))
            })?
            .to_owned();
        let atproto_key = doc.atproto_key.ok_or_else(|| {
            DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                "no #atproto repository signing key in the DID document of `{did}`"
            )))
        })?;
        let url = format!(
            "{}/xrpc/com.atproto.sync.getRecord?did={}&collection={DECLARATION_COLLECTION}&rkey={DECLARATION_RKEY}",
            pds.trim_end_matches('/'),
            chat_wire::urlencode_form_component(did),
        );
        // Public proof read on the account's independently resolved PDS: never attach a bearer.
        let out = send_bounded_http_typed(
            self.http.get(&url),
            deletion_authority::MAX_REVOCATION_PROOF_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| match e {
            BoundedHttpError::BodyTooLarge { limit } => {
                DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                    "chat.declaration sync.getRecord for `{did}` exceeded {limit}-byte ceiling"
                )))
            }
            BoundedHttpError::Redirected { .. } => {
                DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                    "chat.declaration sync.getRecord for `{did}` was redirected; redirects are refused"
                )))
            }
            other => DeclarationReadError::Unreachable(MLSError::Internal(format!(
                "chat.declaration sync.getRecord for `{did}` failed: {other}"
            ))),
        })?;
        let status = out.status;
        if status >= 500 || matches!(status, 408 | 429) {
            return Err(DeclarationReadError::Unreachable(MLSError::Internal(
                format!("chat.declaration sync.getRecord for `{did}` failed with HTTP {status}"),
            )));
        }
        if status != 200 {
            return Err(DeclarationReadError::Invalid(MLSError::Cryptography(
                format!(
                    "chat.declaration sync.getRecord for `{did}` returned HTTP {status} without a proof"
                ),
            )));
        }
        let body = out.body;
        let (proved, rev) = catbird_mls::labyrinth::repo_proof::verify_car_record_proof_with_rev(
            &body,
            did,
            DECLARATION_COLLECTION,
            DECLARATION_RKEY,
            &atproto_key,
        )
        .map_err(|e| {
            DeclarationReadError::Invalid(MLSError::Cryptography(format!(
                "chat.declaration proof for `{did}`: {e}"
            )))
        })?;
        self.observe_pds_repo_rev_floor_wasm(did, &rev, &format!("chat.declaration for `{did}`"))
            .map_err(DeclarationReadError::Invalid)?;
        let declared = proved
            .map(|(_, record)| declared_delivery_service(&record))
            .transpose()
            .map_err(DeclarationReadError::Invalid)?;
        Ok((declared, rev))
    }

    pub(crate) async fn resolve_peer_home_ds_did(
        &self,
        session_token: &str,
        did: &str,
    ) -> Result<Option<String>, MLSError> {
        let did = catbird_mls::client::did_url::bare_did(did);
        let cache_key = format!("declaration_proven:{did}");
        match self.read_proven_declaration(session_token, did).await {
            Ok((delivery_service, rev)) => {
                let proven = WasmProvenDeclaration {
                    delivery_service: delivery_service.clone(),
                    rev,
                    proven_at_ms: now_ms(),
                };
                let encoded = serde_json::to_string(&proven)
                    .map_err(|e| MLSError::Internal(format!("encode proven declaration: {e}")))?;
                self.require_db_mls()?.write_tx(|tx| {
                    tx.put_account_meta(&cache_key, &encoded, proven.proven_at_ms)
                })?;
                Ok(delivery_service)
            }
            Err(DeclarationReadError::Invalid(error)) => Err(error),
            Err(DeclarationReadError::Unreachable(error)) => {
                let backend = self.require_db_mls()?.backend();
                let cached = backend.get_account_meta(&cache_key)?;
                let changed = backend.get_account_meta(&did_identity_changed_key(did))?;
                if changed.is_some() {
                    return Err(MLSError::Cryptography(format!(
                        "chat.declaration last-proven answer predates the repository identity change for `{did}`"
                    )));
                }
                let Some(proven) =
                    cached.and_then(|raw| serde_json::from_str::<WasmProvenDeclaration>(&raw).ok())
                else {
                    return Err(error);
                };
                self.observe_pds_repo_rev_floor_wasm(
                    did,
                    &proven.rev,
                    &format!("cached chat.declaration for `{did}`"),
                )?;
                Ok(proven.delivery_service)
            }
        }
    }

    pub(super) async fn resolve_direct_request_coordinator(
        &self,
        session_token: &str,
        actor_did: &str,
        recipient_did: &str,
    ) -> Result<String, MLSError> {
        if actor_did == recipient_did {
            return Err(MLSError::Cryptography(
                "C33 participants must be distinct".into(),
            ));
        }
        let actor_home = self
            .resolve_peer_home_ds_did(session_token, actor_did)
            .await?
            .ok_or_else(|| MLSError::Cryptography("C33 actor home DS unavailable".into()))?;
        let recipient_home = self
            .resolve_peer_home_ds_did(session_token, recipient_did)
            .await?
            .ok_or_else(|| MLSError::Cryptography("C33 recipient home DS unavailable".into()))?;
        dr_transcript::derive_deterministic_coordinator(&actor_home, &recipient_home)
            .map_err(|e| MLSError::Cryptography(format!("C33 coordinator: {e}")))
    }

    pub(super) async fn resolve_sequencer_receipt_key_sec1(
        &self,
        session_token: &str,
        sequencer_did: &str,
        kid_hint: &str,
        persist: bool,
    ) -> Result<Vec<u8>, MLSError> {
        let clean_did = sequencer_did.split('#').next().unwrap_or(sequencer_did);
        let cache_key = format!("receipt_pub_sec1_b64:{clean_did}:{kid_hint}");
        let db = self.require_db_mls()?;
        if let Some(cached_b64) = db.backend().get_account_meta(&cache_key)? {
            if let Ok(sec1) = STANDARD.decode(cached_b64.trim()) {
                if !sec1.is_empty() {
                    return Ok(sec1);
                }
            }
        }
        let doc_bytes = self
            .resolve_did_document(session_token, clean_did)
            .await?
            .ok_or_else(|| {
                MLSError::Cryptography(format!(
                    "I13: unable to resolve DID document for `{clean_did}`"
                ))
            })?;
        let sec1 = chat_wire::decode_p256_sec1_from_did_doc(&doc_bytes, clean_did, kid_hint)?;
        if persist {
            db.write_tx(|tx| tx.put_account_meta(&cache_key, &STANDARD.encode(&sec1), now_ms()))?;
        }
        Ok(sec1)
    }

    pub(crate) async fn fetch_sequencer_receipt_key_sec1(
        &self,
        session_token: &str,
        sequencer_did: &str,
        kid_hint: &str,
    ) -> Result<Vec<u8>, MLSError> {
        self.resolve_sequencer_receipt_key_sec1(session_token, sequencer_did, kid_hint, true)
            .await
    }

    /// The sequencer's key for the exact retained method that signed `receipt` (`I13`, G3):
    /// the method its `kid` names, never a fixed generation. Resolved outside `write_tx` (`I6`).
    pub(crate) async fn receipt_key_for(
        &self,
        session_token: &str,
        sequencer_did: &str,
        receipt: &Value,
    ) -> Result<Vec<u8>, MLSError> {
        let kid = chat_wire::sequencer_receipt_kid(sequencer_did, receipt)?;
        self.fetch_sequencer_receipt_key_sec1(session_token, sequencer_did, kid)
            .await
    }
    /// The PDS-authorized key of exactly `(did, device)`, reading `did`'s device records once.
    pub(crate) async fn pds_device_key(
        &self,
        session_token: &str,
        peer_map: &mut BTreeMap<String, Vec<(String, Vec<u8>)>>,
        did: &str,
        device: &str,
    ) -> Result<Vec<u8>, MLSError> {
        if !peer_map.contains_key(did) {
            let pairs = self
                .verify_peer_device_keys_via_pds(session_token, did)
                .await?;
            peer_map.insert(did.to_owned(), pairs);
        }
        chat_wire::authorized_device_key(did, device, peer_map)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| {
                MLSError::Cryptography(format!("I4: {did}#{device} is not a PDS-authorized device"))
            })
    }
}

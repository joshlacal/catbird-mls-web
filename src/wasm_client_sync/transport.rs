//! Bounded HTTP, DS/PDS transport, and authenticated request helpers.

#[allow(unused_imports)]
use super::*;

struct ReleaseInFlightGuard<'a> {
    pool: &'a std::cell::RefCell<crate::wasm_client::ServiceAuthTokenPool>,
    nsid: String,
    generation: u64,
    remaining: usize,
}

impl ReleaseInFlightGuard<'_> {
    fn release_now(&mut self) {
        if self.remaining > 0 {
            let count = std::mem::take(&mut self.remaining);
            self.pool
                .borrow_mut()
                .release_in_flight(&self.nsid, self.generation, count);
        }
    }
}

impl Drop for ReleaseInFlightGuard<'_> {
    fn drop(&mut self) {
        self.release_now();
    }
}

#[derive(Debug)]
pub(crate) enum BoundedHttpError {
    Transport(String),
    Timeout(u64),
    BodyTooLarge {
        limit: usize,
    },
    Redirected {
        requested_url: String,
        final_url: String,
    },
}

impl std::fmt::Display for BoundedHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(msg) => f.write_str(msg),
            Self::Timeout(ms) => write!(f, "HTTP request timed out after {ms}ms"),
            Self::BodyTooLarge { limit } => {
                write!(f, "HTTP response exceeded {limit}-byte streaming ceiling")
            }
            Self::Redirected {
                requested_url,
                final_url,
            } => write!(
                f,
                "HTTP request to `{requested_url}` was redirected to `{final_url}`; redirects are refused"
            ),
        }
    }
}

pub(crate) struct BoundedHttpOutput {
    pub(crate) status: u16,
    pub(crate) final_url: String,
    pub(crate) content_type: Option<String>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

/// A `mls-ds` answer of any status, for `c33_refused`, `ds_post_json`, and OD-1C to inspect.
pub(crate) struct DsResponse {
    pub(crate) status: u16,
    pub(crate) retry_after: Option<String>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

pub(crate) fn check_ds_post_json_status(
    nsid: &str,
    response: DsResponse,
) -> Result<Vec<u8>, MLSError> {
    if !(200..300).contains(&response.status) {
        return Err(MLSError::Internal(format!(
            "POST {nsid} returned HTTP {}: {}",
            response.status,
            String::from_utf8_lossy(&response.body)
        )));
    }
    Ok(response.body)
}

pub(crate) async fn send_bounded_http_typed(
    request: reqwest::RequestBuilder,
    max_2xx_bytes: usize,
    max_err_bytes: usize,
    timeout_ms: u64,
) -> Result<BoundedHttpOutput, BoundedHttpError> {
    use futures_util::StreamExt;

    let (client, built) = request
        .timeout(std::time::Duration::from_millis(timeout_ms))
        .build_split();
    let req = built.map_err(|e| BoundedHttpError::Transport(e.to_string()))?;
    let requested_url = req.url().as_str().to_owned();
    race_with_timeout(
        async move {
            let response = client
                .execute(req)
                .await
                .map_err(|e| BoundedHttpError::Transport(e.to_string()))?;
            let status = response.status().as_u16();
            let final_url = response.url().as_str().to_owned();
            if !crate::security_policy::endpoints_match(&final_url, &requested_url) {
                return Err(BoundedHttpError::Redirected {
                    requested_url,
                    final_url,
                });
            }
            let mut content_type = None;
            let mut headers = Vec::new();
            for (name, value) in response.headers() {
                if let Ok(val_str) = value.to_str() {
                    if name.as_str().eq_ignore_ascii_case("content-type") {
                        content_type = Some(val_str.to_owned());
                    }
                    headers.push((name.as_str().to_owned(), val_str.to_owned()));
                }
            }
            let is_2xx = (200..300).contains(&status);
            let limit = if is_2xx { max_2xx_bytes } else { max_err_bytes };
            if is_2xx
                && response
                    .content_length()
                    .is_some_and(|len| len > limit as u64)
            {
                return Err(BoundedHttpError::BodyTooLarge { limit });
            }
            let mut stream = response.bytes_stream();
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| BoundedHttpError::Transport(e.to_string()))?;
                if chunk.len() > limit.saturating_sub(bytes.len()) {
                    if is_2xx {
                        return Err(BoundedHttpError::BodyTooLarge { limit });
                    }
                    let take = limit.saturating_sub(bytes.len());
                    bytes.extend_from_slice(&chunk[..take]);
                    break;
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(BoundedHttpOutput {
                status,
                final_url,
                content_type,
                headers,
                body: bytes,
            })
        },
        timeout_ms,
    )
    .await
}

pub(crate) async fn send_bounded_http(
    request: reqwest::RequestBuilder,
    max_2xx_bytes: usize,
    max_err_bytes: usize,
    timeout_ms: u64,
) -> Result<BoundedHttpOutput, String> {
    send_bounded_http_typed(request, max_2xx_bytes, max_err_bytes, timeout_ms)
        .await
        .map_err(|e| e.to_string())
}

impl WasmMlsClient {
    pub(crate) fn effective_auth_token(&self) -> Option<zeroize::Zeroizing<String>> {
        if self.petrel_auth.borrow().is_some() {
            return Some(zeroize::Zeroizing::new("__petrel_oauth__".to_string()));
        }
        if let Some(tok) = self
            .auth_token
            .borrow()
            .as_ref()
            .filter(|s| !s.trim().is_empty())
        {
            return Some(tok.clone());
        }
        crate::public_api_auth_token()
    }

    pub(crate) fn canonical_uuid_v4_device_id(&self) -> Option<String> {
        if BareDid::parse(&self.account_did).is_err() {
            return None;
        }
        let uuid = uuid_v4(&self.device_id)?;
        Some(uuid.hyphenated().to_string())
    }

    pub(crate) fn live_session(&self) -> Option<(zeroize::Zeroizing<String>, String)> {
        Some((
            self.effective_auth_token()?,
            self.canonical_uuid_v4_device_id()?,
        ))
    }

    /// Live session for sends and group creation; there is no local-only fallback.
    pub(crate) fn require_live_session(
        &self,
    ) -> Result<(zeroize::Zeroizing<String>, String), MLSError> {
        let device = self
            .canonical_uuid_v4_device_id()
            .ok_or_else(|| MLSError::invalid_input("device_id must be a UUIDv4"))?;
        let token = self
            .effective_auth_token()
            .ok_or_else(|| MLSError::InvalidState("not authenticated: call setAuthToken".into()))?;
        Ok((token, device))
    }

    pub(crate) fn ds_base(&self) -> String {
        self.home_ds_endpoint.trim_end_matches('/').to_string()
    }

    pub(crate) fn pds_base(&self) -> String {
        self.pds_endpoint.trim_end_matches('/').to_string()
    }

    pub(crate) fn require_db_mls(&self) -> Result<&WasmAccountDb<Rc<SqliteConn>>, MLSError> {
        self.db.as_ref().ok_or(MLSError::ContextClosed)
    }

    pub(crate) fn load_enrolled_signer_and_auth_gen(
        &self,
    ) -> Result<(SignatureKeyPair, i64), MLSError> {
        let db = self.require_db_mls()?;
        let signer_raw = db
            .backend()
            .get_labyrinth_state("device_signer_json")?
            .ok_or_else(|| MLSError::InvalidState("WasmMlsClient is not enrolled".to_string()))?;
        let signer: SignatureKeyPair = serde_json::from_slice(&signer_raw)
            .map_err(|e| MLSError::Internal(format!("deserialize device_signer_json: {e}")))?;
        let auth_gen = db
            .backend()
            .get_account_meta("auth_generation")?
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(1)
            .max(1);
        Ok((signer, auth_gen))
    }

    pub(crate) fn send_auth_scope_key(&self, session_token: &str) -> String {
        let aud_clean = self
            .home_ds_did
            .split('#')
            .next()
            .unwrap_or(&self.home_ds_did);
        if let Some(auth) = self.petrel_auth.borrow().as_ref() {
            return format!(
                "petrel:{:x}:{}:{}",
                Rc::as_ptr(auth) as usize,
                self.account_did,
                aud_clean
            );
        }
        let tok_hash = hex::encode(Sha256::digest(session_token.as_bytes()));
        format!("bearer:{tok_hash}:{}:{aud_clean}", self.account_did)
    }

    /// Mint a fresh DS service-auth token, returning `(jwt, was_real_service_token)`.
    /// Fails closed (`acf_95965bf9`): never falls back to forwarding `session_token`, binds `aud`
    /// to `<home_ds_did>#atproto_mls`, and bounds the PDS response to `<= 16 KiB`.
    async fn mint_fresh_ds_auth_token(
        &self,
        session_token: &str,
        nsid: &str,
    ) -> Result<(String, bool), MLSError> {
        let audience = crate::security_policy::format_ds_service_auth_audience(&self.home_ds_did)
            .map_err(MLSError::invalid_input)?;
        // Bind first: an `if let` scrutinee temporary (edition 2021) would keep
        // the `Ref` alive across the awaits below, so a concurrent
        // `bindPetrelAuth` would panic with "already borrowed".
        let petrel_auth = self.petrel_auth.borrow().clone();
        if let Some(auth) = petrel_auth {
            let tok = auth
                .service_token(&self.account_did, &audience, nsid)
                .await
                .map_err(MLSError::Internal)?;
            if tok.trim().is_empty() {
                return Err(MLSError::Internal(
                    "Petrel service_token returned an empty token".into(),
                ));
            }
            return Ok((tok, true));
        }
        let url = format!(
            "{}/xrpc/com.atproto.server.getServiceAuth?aud={}&lxm={}",
            self.pds_base(),
            chat_wire::urlencode_form_component(&audience),
            chat_wire::urlencode_form_component(nsid),
        );
        let out = send_bounded_http(
            self.http
                .get(&url)
                .bearer_auth(session_token)
                .header("Accept", "application/json"),
            crate::security_policy::MAX_SERVICE_AUTH_RESPONSE_BYTES,
            crate::security_policy::MAX_SERVICE_AUTH_RESPONSE_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("getServiceAuth({nsid}) failed: {e}")))?;
        let tok = crate::security_policy::parse_service_auth_response(
            out.status,
            &out.body,
            session_token,
        )
        .map_err(|e| MLSError::Internal(format!("getServiceAuth({nsid}): {e}")))?;
        Ok((tok, true))
    }

    /// Pre-warm a single-use (`<40s` max age, never reused) `sendMessage` service-auth
    /// token in the shared per-NSID pool (`WP-4`, `ENFORCE_JTI=true` safe).
    pub(crate) async fn warm_send_service_auth_impl(&self) -> Result<bool, MLSError> {
        const SEND_MESSAGE_NSID: &str = "blue.catbird.chat.sendMessage";

        let Some((session_token, _)) = self.live_session() else {
            return Ok(false);
        };
        if self.db.is_none() {
            return Ok(false);
        }
        let scope_key = self.send_auth_scope_key(&session_token);
        let now = now_ms();
        let has_fresh = self.service_auth_pool.borrow_mut().has_fresh(
            SEND_MESSAGE_NSID,
            &scope_key,
            now,
            crate::wasm_client::SERVICE_AUTH_WARM_REFRESH_THRESHOLD_MS,
        );
        if has_fresh {
            return Ok(true);
        }
        let Some(generation) = self
            .service_auth_pool
            .borrow_mut()
            .reserve_one_refresh_slot(SEND_MESSAGE_NSID, MAX_CONCURRENT_ROOM_TASKS, now)
        else {
            return Ok(false);
        };
        let mut guard = ReleaseInFlightGuard {
            pool: &self.service_auth_pool,
            nsid: SEND_MESSAGE_NSID.to_string(),
            generation,
            remaining: 1,
        };

        let minted_at_ms = now_ms();
        let (tok, is_real_service_token) = self
            .mint_fresh_ds_auth_token(&session_token, SEND_MESSAGE_NSID)
            .await?;
        guard.release_now();
        if !is_real_service_token || self.db.is_none() {
            return Ok(false);
        }
        let Some((cur_session_token, _)) = self.live_session() else {
            return Ok(false);
        };
        if self.send_auth_scope_key(&cur_session_token) != scope_key {
            return Ok(false);
        }
        let pushed = self.service_auth_pool.borrow_mut().push(
            SEND_MESSAGE_NSID,
            crate::wasm_client::PooledServiceAuthToken {
                scope_key,
                token: zeroize::Zeroizing::new(tok),
                minted_at_ms,
            },
            generation,
            MAX_CONCURRENT_ROOM_TASKS,
            now_ms(),
        );
        Ok(pushed)
    }

    /// Pre-warm up to `min(desired, MAX_CONCURRENT_ROOM_TASKS)` single-use service-auth tokens
    /// for `nsid`, bounded by both the per-NSID cap and the global pool cap.
    ///
    /// Best-effort: transient PDS errors are logged and do not fail the caller's batch sweep.
    pub(crate) async fn warm_service_auth_tokens(
        &self,
        session_token: &str,
        nsid: &str,
        desired: usize,
    ) -> usize {
        if desired == 0 || self.db.is_none() || self.live_session().is_none() {
            return 0;
        }
        let scope_key = self.send_auth_scope_key(session_token);
        let (to_spawn, generation) = self.service_auth_pool.borrow_mut().reserve_warm_slots(
            nsid,
            desired,
            MAX_CONCURRENT_ROOM_TASKS,
            now_ms(),
        );
        if to_spawn == 0 {
            return 0;
        }
        let guards: Vec<ReleaseInFlightGuard<'_>> = (0..to_spawn)
            .map(|_| ReleaseInFlightGuard {
                pool: &self.service_auth_pool,
                nsid: nsid.to_string(),
                generation,
                remaining: 1,
            })
            .collect();
        let minted: Vec<usize> = stream::iter(guards)
            .map(|mut guard| {
                let scope_key = &scope_key;
                async move {
                    let minted_at_ms = now_ms();
                    let res = self.mint_fresh_ds_auth_token(session_token, nsid).await;
                    guard.release_now();
                    match res {
                        Ok((tok, true)) => {
                            if self.db.is_none() {
                                return 0;
                            }
                            let Some((cur_session_token, _)) = self.live_session() else {
                                return 0;
                            };
                            if self.send_auth_scope_key(&cur_session_token) != *scope_key {
                                return 0;
                            }
                            let pushed = self.service_auth_pool.borrow_mut().push(
                                nsid,
                                crate::wasm_client::PooledServiceAuthToken {
                                    scope_key: scope_key.clone(),
                                    token: zeroize::Zeroizing::new(tok),
                                    minted_at_ms,
                                },
                                generation,
                                MAX_CONCURRENT_ROOM_TASKS,
                                now_ms(),
                            );
                            usize::from(pushed)
                        }
                        Ok((_, false)) => 0,
                        Err(error) => {
                            tracing::debug!(nsid, %error, "bounded service-auth pre-warm failed");
                            0
                        }
                    }
                }
            })
            .buffer_unordered(to_spawn)
            .collect()
            .await;
        minted.into_iter().sum()
    }

    pub(crate) async fn mint_ds_auth_token(
        &self,
        session_token: &str,
        nsid: &str,
    ) -> Result<String, MLSError> {
        let scope_key = self.send_auth_scope_key(session_token);
        let cached = self.service_auth_pool.borrow_mut().pop_valid(
            nsid,
            &scope_key,
            now_ms(),
            crate::wasm_client::SERVICE_AUTH_TOKEN_MAX_AGE_MS,
        );
        if let Some(token) = cached {
            return Ok((*token).clone());
        }
        let (tok, _) = self.mint_fresh_ds_auth_token(session_token, nsid).await?;
        Ok(tok)
    }

    /// POST JSON to `mls-ds` and return every answer with its status and `Retry-After`, so
    /// callers like `c33_refused` can decide. A transport failure stays an `Err`: its outcome is unknown.
    pub(crate) async fn ds_post_raw(
        &self,
        session_token: &str,
        nsid: &str,
        body: Vec<u8>,
    ) -> Result<DsResponse, MLSError> {
        let jwt = self.mint_ds_auth_token(session_token, nsid).await?;
        let url = format!("{}/xrpc/{nsid}", self.ds_base());
        let out = send_bounded_http(
            self.http
                .post(&url)
                .bearer_auth(&jwt)
                .header("Content-Type", "application/json")
                .body(body),
            catbird_mls::labyrinth::transport::MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("POST {nsid} failed: {e}")))?;
        let retry_after = out
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .map(|(_, val)| val.clone());
        Ok(DsResponse {
            status: out.status,
            retry_after,
            headers: out.headers,
            body: out.body,
        })
    }

    pub(crate) async fn ds_post_json(
        &self,
        session_token: &str,
        nsid: &str,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, MLSError> {
        let response = self.ds_post_raw(session_token, nsid, body).await?;
        check_ds_post_json_status(nsid, response)
    }

    /// POST one signed clean-chat mutation and return its 2xx answer. An answer that sequences
    /// this device's own control must verify first ([`verify_own_entry_answer`]): any other answer
    /// is an error, so no caller moves its cursor, writes coordinates or merges a staged commit.
    pub(crate) async fn submit_signed_chat_op(
        &self,
        session_token: &str,
        device_id: &str,
        auth_generation: Option<i64>,
        operation: CanonicalOperation,
        body_value: &Value,
        signer: &SignatureKeyPair,
    ) -> Result<Value, MLSError> {
        self.submit_signed_chat_op_for_authority(
            session_token,
            SignedChatSubmission {
                device_id,
                auth_generation,
                operation,
                body_value,
                signer,
            },
            None,
        )
        .await
    }

    pub(crate) async fn submit_signed_chat_op_for_authority(
        &self,
        session_token: &str,
        submission: SignedChatSubmission<'_>,
        receipt_authority: Option<&str>,
    ) -> Result<Value, MLSError> {
        let SignedChatSubmission {
            device_id,
            auth_generation,
            operation,
            body_value,
            signer,
        } = submission;
        let prepared = chat_wire::sign_clean_chat_mutation(
            &self.account_did,
            device_id,
            auth_generation,
            operation,
            body_value,
            signer,
        )?;
        let nsid = prepared
            .path
            .strip_prefix("/xrpc/")
            .unwrap_or(&prepared.path)
            .to_string();
        self.submit_prepared_signed_chat_op_for_authority(
            session_token,
            operation,
            &nsid,
            prepared.body.unwrap_or_default(),
            signer.public(),
            receipt_authority,
        )
        .await
    }

    /// Submit already-signed bytes without rebuilding them. Group-creation recovery uses this
    /// after reopening so the DS sees exactly the request whose genesis state was journaled.
    pub(crate) async fn submit_prepared_signed_chat_op_for_authority(
        &self,
        session_token: &str,
        operation: CanonicalOperation,
        nsid: &str,
        request: Vec<u8>,
        signer_public_key: &[u8],
        receipt_authority: Option<&str>,
    ) -> Result<Value, MLSError> {
        let own_request = matches!(
            operation,
            CanonicalOperation::SubmitTransition
                | CanonicalOperation::CreateConversation
                | CanonicalOperation::AcceptConversation
                | CanonicalOperation::RevokeInviteLink
                | CanonicalOperation::RequestLeave
        )
        .then(|| serde_json::from_slice::<Value>(&request))
        .transpose()?;
        let od1c_ctx = if matches!(
            operation,
            CanonicalOperation::SendMessage
                | CanonicalOperation::SubmitTransition
                | CanonicalOperation::RequestLeafRecovery
                | CanonicalOperation::PublishTyping
        ) {
            let cid_opt = serde_json::from_slice::<Value>(&request)
                .ok()
                .and_then(|v| {
                    let body = v.pointer("/signedRequest/body").unwrap_or(&v);
                    body.get("prior")
                        .or_else(|| body.get("boundCoordinate"))
                        .or_else(|| body.get("next"))
                        .and_then(|c| c.get("conversationId"))
                        .and_then(Value::as_str)
                        .or_else(|| body.get("conversationId").and_then(Value::as_str))
                        .map(str::to_owned)
                });
            match cid_opt {
                Some(cid) => self.load_channel_od1c_binding_context(&cid)?,
                None => None,
            }
        } else {
            None
        };
        let force_mint_when_enabled = matches!(operation, CanonicalOperation::RequestLeafRecovery);
        let bytes = self
            .ds_post_json_with_od1c(
                session_token,
                nsid,
                request,
                od1c_ctx.as_ref().map(|(b, e)| (b, *e)),
                force_mint_when_enabled,
            )
            .await?;
        if bytes.iter().all(|byte| byte.is_ascii_whitespace()) {
            return Err(MLSError::Internal(format!(
                "POST {nsid} returned empty response body"
            )));
        }
        let answer_value: Value = serde_json::from_slice(&bytes)
            .map_err(|e| MLSError::Internal(format!("parse {operation:?} JSON: {e}")))?;
        if let Some(submitted) = &own_request {
            let answer = match operation {
                CanonicalOperation::CreateConversation => &answer_value["result"],
                CanonicalOperation::RequestLeave => {
                    answer_value.get("result").ok_or_else(|| {
                        MLSError::Cryptography(
                            "unverified answer to own request: missing result".into(),
                        )
                    })?
                }
                _ => &answer_value,
            };
            verify_own_entry_answer(answer, submitted)?;
            let signed = &submitted["signedRequest"];
            let kind = signed
                .pointer("/body/$type")
                .and_then(Value::as_str)
                .and_then(SignedMutationKind::from_type_id)
                .ok_or_else(|| MLSError::Cryptography("own answer has no control kind".into()))?;
            let (verified_body, request_digest) =
                chat_wire::verify_signed_mutation_body_and_digest(signed, kind, signer_public_key)?;
            let cid = verified_body
                .get("next")
                .or_else(|| verified_body.get("prior"))
                .or_else(|| verified_body.get("successor"))
                .and_then(|coordinate| coordinate["conversationId"].as_str())
                .or_else(|| verified_body["conversationId"].as_str())
                .ok_or_else(|| {
                    MLSError::Cryptography("own control has no conversationId".into())
                })?;
            let sequencer_did = match receipt_authority {
                Some(authority) => authority.to_owned(),
                None => self
                    .require_db_mls()?
                    .backend()
                    .get_conversation(cid)?
                    .map(|conversation| conversation.sequencer_did)
                    .unwrap_or_else(|| self.home_ds_did.clone()),
            };
            self.verify_control_entry_receipt(
                session_token,
                &sequencer_did,
                cid,
                &answer["entry"],
                &verified_body,
                &request_digest,
            )
            .await?;
        }
        Ok(answer_value)
    }

    pub(crate) async fn ds_signed_get(
        &self,
        session_token: &str,
        canonical_dev_id: &str,
        nsid: &str,
        query_pairs: &[(&str, &str)],
        signer: &SignatureKeyPair,
    ) -> Result<Value, MLSError> {
        let inventory_key = (nsid == "blue.catbird.chat.getConversations").then(|| {
            format!(
                "inventory_retry_at_ms:{}:{canonical_dev_id}",
                self.home_ds_did
            )
        });
        if let Some(key) = &inventory_key {
            let now = now_ms();
            let db = self.require_db_mls()?;
            let (deadline, needs_rewrite) = inventory_retry_deadline(db.backend(), key, now)?;
            if needs_rewrite {
                db.write_tx(|tx| tx.put_account_meta(key, &deadline.to_string(), now))?;
            }
            if now < deadline {
                return Err(MLSError::Internal(format!(
                    r#"GET {nsid} returned HTTP 429: {{"error":"RateLimited","message":"RateLimited"}}"#
                )));
            }
        }
        let jwt = self.mint_ds_auth_token(session_token, nsid).await?;
        let canonical_query = chat_wire::canonical_query_string(query_pairs);
        let url = if canonical_query.is_empty() {
            format!("{}/xrpc/{nsid}", self.ds_base())
        } else {
            format!("{}/xrpc/{nsid}?{canonical_query}", self.ds_base())
        };
        let headers = chat_wire::build_chat_read_headers(
            nsid,
            &canonical_query,
            &self.account_did,
            canonical_dev_id,
            signer,
            now_ms(),
        )?;
        let mut req = self.http.get(&url).bearer_auth(&jwt);
        for h in &headers {
            req = req.header(&h.name, &h.value);
        }
        let out = send_bounded_http(
            req,
            catbird_mls::labyrinth::transport::MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("GET {nsid} failed: {e}")))?;
        let status = out.status;
        // Only this signed account inventory read uses the service's discovery quota.
        // Clamp `Retry-After` to `<= 900s` on both write and read (`acf_cb71d30e`).
        let retry_after = if inventory_key.is_some() && status == 429 {
            let header_val = out
                .headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
                .map(|(_, val)| val.as_str());
            crate::security_policy::parse_clamped_retry_after_secs(header_val)
        } else {
            None
        };
        let bytes = out.body;
        if !(200..300).contains(&status) {
            if let (Some(key), Some(seconds)) = (inventory_key, retry_after) {
                if serde_json::from_slice::<Value>(&bytes)
                    .is_ok_and(|body| body["error"] == "RateLimited")
                {
                    let now = now_ms();
                    let deadline =
                        crate::security_policy::compute_clamped_retry_deadline_ms(now, seconds);
                    self.require_db_mls()?.write_tx(|tx| {
                        let (existing, rewrite) = inventory_retry_deadline(tx, &key, now)?;
                        if rewrite || deadline > existing {
                            tx.put_account_meta(&key, &deadline.to_string(), now)?;
                        }
                        Ok(())
                    })?;
                }
            }
            return Err(MLSError::Internal(format!(
                "GET {nsid} returned HTTP {status}: {}",
                String::from_utf8_lossy(&bytes)
            )));
        }
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Err(MLSError::Internal(format!(
                "GET {nsid} returned empty response body"
            )));
        }
        let val: Value = serde_json::from_slice(&bytes)
            .map_err(|e| MLSError::Internal(format!("parse {nsid} JSON: {e}")))?;
        Ok(val)
    }

    async fn pds_request(
        &self,
        session_token: &str,
        method: http::Method,
        path: &str,
        json_body: Option<Vec<u8>>,
    ) -> Result<(u16, Option<String>, Vec<u8>), MLSError> {
        // Bind first: an `if let` scrutinee temporary (edition 2021) would keep
        // the `Ref` alive across the awaits below, so a concurrent
        // `bindPetrelAuth` would panic with "already borrowed".
        let petrel_auth = self.petrel_auth.borrow().clone();
        if let Some(auth) = petrel_auth {
            let (nsid, params) =
                crate::wasm_auth::split_xrpc_path(path).map_err(MLSError::Internal)?;
            let body = json_body.map(|b| (bytes::Bytes::from(b), "application/json".to_string()));
            let resp = auth
                .pds_exchange(
                    &self.account_did,
                    method.clone(),
                    &nsid,
                    params,
                    http::HeaderMap::new(),
                    body,
                )
                .await
                .map_err(|e| {
                    MLSError::Internal(format!("{} {path} failed: {e}", method.as_str()))
                })?;
            let status = resp.status().as_u16();
            let content_type = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            return Ok((status, content_type, resp.into_body().to_vec()));
        }
        let method_str = method.as_str();
        let url = format!("{}{path}", self.pds_base());
        let mut req = match method {
            http::Method::POST => self.http.post(&url),
            http::Method::GET => self.http.get(&url),
            _ => {
                return Err(MLSError::Internal(format!(
                    "unsupported PDS HTTP method: {method_str}"
                )))
            }
        }
        .bearer_auth(session_token);
        if let Some(body) = json_body {
            req = req.header("Content-Type", "application/json").body(body);
        }
        let out = send_bounded_http(
            req,
            catbird_mls::labyrinth::transport::MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("{method_str} {path} failed: {e}")))?;
        Ok((out.status, out.content_type, out.body))
    }

    pub(crate) async fn pds_post_json(
        &self,
        session_token: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<(u16, Vec<u8>), MLSError> {
        let (status, _, body) = self
            .pds_request(session_token, http::Method::POST, path, Some(body))
            .await?;
        Ok((status, body))
    }

    pub(crate) async fn pds_get(
        &self,
        session_token: &str,
        path: &str,
    ) -> Result<(u16, Option<String>, Vec<u8>), MLSError> {
        self.pds_request(session_token, http::Method::GET, path, None)
            .await
    }

    pub(crate) async fn pds_get_with_headers(
        &self,
        session_token: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), MLSError> {
        let petrel_auth = self.petrel_auth.borrow().clone();
        if let Some(auth) = petrel_auth {
            let (nsid, params) =
                crate::wasm_auth::split_xrpc_path(path).map_err(MLSError::Internal)?;
            let mut hmap = http::HeaderMap::new();
            for (k, v) in extra_headers {
                if let (Ok(name), Ok(val)) = (
                    http::header::HeaderName::from_bytes(k.as_bytes()),
                    http::header::HeaderValue::from_str(v),
                ) {
                    hmap.insert(name, val);
                }
            }
            let resp = auth
                .pds_exchange(
                    &self.account_did,
                    http::Method::GET,
                    &nsid,
                    params,
                    hmap,
                    None,
                )
                .await
                .map_err(|e| MLSError::Internal(format!("GET {path} failed: {e}")))?;
            let status = resp.status().as_u16();
            let headers = resp
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|val| (k.as_str().to_owned(), val.to_owned()))
                })
                .collect();
            return Ok((status, headers, resp.into_body().to_vec()));
        }
        let url = format!("{}{path}", self.pds_base());
        let mut req = self.http.get(&url).bearer_auth(session_token);
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        let out = send_bounded_http(
            req,
            catbird_mls::labyrinth::transport::MAX_LABYRINTH_XRPC_RESPONSE_BYTES,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("GET {path} failed: {e}")))?;
        Ok((out.status, out.headers, out.body))
    }

    /// Mint a `blue.catbird.chat.getSubscriptionTicket` ticket bound to the current account/device.
    pub(crate) async fn prepare_subscription_ticket_impl(&self) -> Result<Value, MLSError> {
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
        let inv = self
            .ds_signed_get(
                &session_token,
                &canonical_dev_id,
                "blue.catbird.chat.getConversations",
                &[
                    ("actorDeviceId", &canonical_dev_id),
                    ("limit", "1"),
                    ("supportedProtocolVersions", "1"),
                    ("supportedProtocolVersions", "2"),
                ],
                &signer,
            )
            .await?;
        let sid = inv
            .get("inventorySessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                MLSError::Internal("getConversations missing inventorySessionId".into())
            })?;
        let event_cursor = inv
            .get("snapshotEventCursor")
            .and_then(Value::as_str)
            .unwrap_or("0")
            .to_owned();
        let req_body = serde_json::to_vec(&json!({
            "actorDeviceId": canonical_dev_id,
            "inventorySessionId": sid,
            "supportedProtocolVersions": ["1", "2"],
        }))
        .map_err(|e| MLSError::Internal(e.to_string()))?;
        let resp_bytes = self
            .ds_post_json(
                &session_token,
                "blue.catbird.chat.getSubscriptionTicket",
                req_body,
            )
            .await?;
        let mut out: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| MLSError::Internal(format!("parse getSubscriptionTicket: {e}")))?;
        if let Some(obj) = out.as_object_mut() {
            obj.entry("eventCursor")
                .or_insert_with(|| Value::String(event_cursor));
        }
        Ok(out)
    }

    /// Consume a live `subscribeEvents` frame (`WP-1` 0-RTT inline `messageAvailableEvent.entry`
    /// with gap/omitted fallback to `sync_conversation_impl`).
    pub(crate) async fn ingest_live_event_impl(&self, raw_json: &str) -> Result<Value, MLSError> {
        const MAX_EVENT_FRAME_BYTES: usize = 64 * 1024;
        const MAX_INLINE_ENTRY_BYTES: usize = 32 * 1024;

        if raw_json.is_empty() || raw_json.len() > MAX_EVENT_FRAME_BYTES {
            return Err(MLSError::invalid_input(
                "live event frame is empty or exceeds 64 KiB",
            ));
        }
        let frame: Value = serde_json::from_str(raw_json)
            .map_err(|e| MLSError::invalid_input(format!("invalid live event JSON: {e}")))?;
        let payload = frame
            .get("payload")
            .filter(|v| v.is_object())
            .unwrap_or(&frame);
        let event_type = payload
            .get("$type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();

        if event_type.ends_with("typingEvent") {
            return Ok(crate::interaction_wire::parse_typing_event_payload(
                &event_type,
                payload,
            ));
        }
        if event_type.ends_with("watermarkEvent") {
            return Ok(json!({
                "eventType": event_type,
                "conversationId": Value::Null,
                "applied": 0u32,
                "usedInlineEntry": false,
            }));
        }
        if event_type.ends_with("joinRequestEvent") {
            let cid = payload
                .get("conversationId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let join_request_id = payload
                .get("joinRequestId")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let kind = payload
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let requester_did = payload
                .get("requesterDid")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let applied = if kind == "approved"
                && requester_did.as_deref() == Some(self.account_did.as_str())
            {
                self.sync_impl().await?
            } else {
                0
            };
            return Ok(json!({
                "eventType": event_type,
                "conversationId": cid,
                "joinRequestId": join_request_id,
                "joinRequestKind": kind,
                "requesterDid": requester_did,
                "applied": applied,
                "usedInlineEntry": false,
            }));
        }

        if event_type.ends_with("messageAvailableEvent") {
            let raw_cid = payload
                .get("conversationId")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    MLSError::invalid_input("messageAvailableEvent missing conversationId")
                })?;
            let convo_uuid = uuid_v4(raw_cid).ok_or_else(|| {
                MLSError::invalid_input("messageAvailableEvent conversationId must be UUIDv4")
            })?;
            let cid = convo_uuid.hyphenated().to_string();
            let event_seq = payload
                .get("seq")
                .and_then(Value::as_i64)
                .filter(|s| *s >= 1)
                .ok_or_else(|| {
                    MLSError::invalid_input("messageAvailableEvent missing valid seq")
                })?;

            let (session_token, canonical_dev_id) = self.require_live_session()?;
            let (signer, _) = self.load_enrolled_signer_and_auth_gen()?;
            let guard = self.room_sync.acquire(&cid).await;
            let db = self.require_db_mls()?;
            let Some(convo) = db.backend().get_conversation(&cid)? else {
                drop(guard);
                let applied = self.sync_conversation_impl(&cid).await?;
                return Ok(json!({
                    "eventType": event_type,
                    "conversationId": cid,
                    "applied": applied,
                    "usedInlineEntry": false,
                }));
            };
            if self.is_conversation_closed(&cid)? || self.is_retired(&convo)? {
                drop(guard);
                let applied = self.sync_conversation_impl(&cid).await?;
                return Ok(json!({
                    "eventType": event_type,
                    "conversationId": cid,
                    "applied": applied,
                    "usedInlineEntry": false,
                }));
            }
            if event_seq <= convo.last_seq {
                return Ok(json!({
                    "eventType": event_type,
                    "conversationId": cid,
                    "applied": 0u32,
                    "usedInlineEntry": true,
                }));
            }

            let expected_seq = convo.last_seq.max(0).saturating_add(1);
            if event_seq == expected_seq {
                if let Some(raw_entry) = payload.get("entry").filter(|v| v.is_object()) {
                    let entry_bytes_len = serde_json::to_vec(raw_entry)
                        .map(|b| b.len())
                        .unwrap_or(usize::MAX);
                    let entry_type = raw_entry.get("$type").and_then(Value::as_str).unwrap_or("");
                    let is_inline_app = entry_bytes_len <= MAX_INLINE_ENTRY_BYTES
                        && (entry_type.is_empty()
                            || entry_type.ends_with("applicationEntry")
                            || entry_type.ends_with("applicationMessageEntry"))
                        && raw_entry.get("payloadPruned").and_then(Value::as_bool) != Some(true);
                    if is_inline_app {
                        let mut entry_val = raw_entry.clone();
                        if entry_val.get("sequencerReceipt").is_none() {
                            if let Some(rcpt) =
                                payload.get("sequencerReceipt").filter(|v| v.is_object())
                            {
                                if let Some(obj) = entry_val.as_object_mut() {
                                    obj.insert("sequencerReceipt".to_string(), rcpt.clone());
                                }
                            }
                        }
                        if entry_val.get("seq").and_then(Value::as_i64) != Some(event_seq)
                            || entry_val
                                .get("conversationId")
                                .and_then(Value::as_str)
                                .is_some_and(|ecid| ecid != cid)
                        {
                            return Err(MLSError::Cryptography(
                                "WP-1 inline entry seq or conversationId mismatch".into(),
                            ));
                        }
                        let mut pass = EntryPass {
                            max_seq: convo.last_seq,
                            ..EntryPass::default()
                        };
                        self.apply_fetched_entries(
                            &session_token,
                            &canonical_dev_id,
                            &signer,
                            &convo,
                            vec![entry_val],
                            &mut pass,
                        )
                        .await?;
                        // Intentionally skip standalone `acknowledgeEntries` HTTP POST on 0-RTT
                        // push so WP-1 stays 0-RTT and WP-3 piggybacks the ACK on reply.
                        if pass.saw_c33_accept && !pass.was_closed && !pass.was_retired {
                            let _ = self.archive_accepted_opening_messages(&cid).await;
                        }
                        return Ok(json!({
                            "eventType": event_type,
                            "conversationId": cid,
                            "applied": pass.applied,
                            "usedInlineEntry": true,
                        }));
                    }
                }
            }

            drop(guard);
            let applied = self.sync_conversation_impl(&cid).await?;
            return Ok(json!({
                "eventType": event_type,
                "conversationId": cid,
                "applied": applied,
                "usedInlineEntry": false,
            }));
        }

        if let Some(cid) = payload
            .get("conversationId")
            .and_then(Value::as_str)
            .and_then(uuid_v4)
            .map(|u| u.hyphenated().to_string())
        {
            let applied = self.sync_conversation_impl(&cid).await?;
            return Ok(json!({
                "eventType": event_type,
                "conversationId": cid,
                "applied": applied,
                "usedInlineEntry": false,
            }));
        }
        let applied = self.sync_impl().await?;
        Ok(json!({
            "eventType": event_type,
            "conversationId": Value::Null,
            "applied": applied,
            "usedInlineEntry": false,
        }))
    }
}

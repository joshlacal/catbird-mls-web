//! A socket starts after one complete, applied inventory. The snapshot lives only for
//! this call. A failed or interrupted attempt must start fresh, never reuse a partial pass.

use super::*;

const TICKET: &str = "blue.catbird.chat.getSubscriptionTicket";
const RECOVERY: &str = "blue.catbird.chat.getLeafRecoveryInbox";
// Match the native conversation pagination guard. Each page has at most 100 items.
const MAX_PAGES: usize = 100;
const PAGE_SIZE: usize = 100;
pub(super) const MAX_ROOMS: usize = MAX_PAGES * PAGE_SIZE;

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    inventory_session_id: String,
    snapshot_event_cursor: String,
    snapshot_expires_at: chrono::DateTime<chrono::Utc>,
    inventory_scope: Option<Value>,
}

pub(super) struct SubscriptionSetup {
    generation: u64,
    snapshot: Option<Snapshot>,
}

fn incomplete() -> MLSError {
    MLSError::InvalidState("InventoryIncomplete".into())
}

fn mismatch() -> MLSError {
    MLSError::InvalidState("InventorySessionMismatch".into())
}

impl SubscriptionSetup {
    fn check_current(&self, client: &WasmMlsClient) -> Result<(), MLSError> {
        if client.service_auth_pool.borrow().generation() != self.generation {
            return Err(MLSError::InvalidState("AccountSessionChanged".into()));
        }
        // As on native, keep a 30s window to finish establishing the stream.
        if self.snapshot.as_ref().is_some_and(|snapshot| {
            snapshot.snapshot_expires_at.timestamp_millis() <= now_ms().saturating_add(30_000)
        }) {
            return Err(MLSError::InvalidState("InventorySessionExpired".into()));
        }
        Ok(())
    }

    fn observe(&mut self, page: &Value) -> Result<(), MLSError> {
        let snapshot = Snapshot::deserialize(page).map_err(|_| incomplete())?;
        if !(32..=512).contains(&snapshot.inventory_session_id.len())
            || !(1..=512).contains(&snapshot.snapshot_event_cursor.len())
        {
            return Err(incomplete());
        }
        match &self.snapshot {
            None => self.snapshot = Some(snapshot),
            Some(expected) if *expected != snapshot => return Err(mismatch()),
            Some(_) => {}
        }
        Ok(())
    }
}

/// A page cursor belongs to just one domain. Ordinary sync still accepts legacy,
/// single-page responses without subscription metadata.
pub(super) struct InventoryPages<'a> {
    setup: Option<&'a mut SubscriptionSetup>,
    next: Option<String>,
    seen: BTreeSet<String>,
}

impl<'a> InventoryPages<'a> {
    pub(super) fn new(setup: Option<&'a mut SubscriptionSetup>) -> Self {
        Self {
            setup,
            next: None,
            seen: BTreeSet::new(),
        }
    }

    pub(super) fn for_subscription(&self) -> bool {
        self.setup.is_some()
    }

    pub(super) fn has_more(&self) -> bool {
        self.next.is_some()
    }

    pub(super) async fn read(
        &mut self,
        client: &WasmMlsClient,
        session: &SyncSessionContext<'_>,
        nsid: &str,
        session_id: Option<&str>,
    ) -> Result<Value, MLSError> {
        if let Some(setup) = &self.setup {
            setup.check_current(client)?;
        }
        let mut params = vec![
            ("actorDeviceId", session.canonical_dev_id),
            ("limit", "100"),
            ("supportedProtocolVersions", "1"),
            ("supportedProtocolVersions", "2"),
        ];
        if let Some(sid) = session_id {
            params.push(("inventorySessionId", sid));
        }
        if let Some(cursor) = self.next.as_deref() {
            params.push(("pageCursor", cursor));
        }
        let page = client
            .ds_signed_get(
                session.session_token,
                session.canonical_dev_id,
                nsid,
                &params,
                session.signer,
            )
            .await?;
        if let Some(setup) = &mut self.setup {
            setup.observe(&page)?;
            setup.check_current(client)?;
            if page["items"]
                .as_array()
                .is_none_or(|items| items.len() > PAGE_SIZE)
            {
                return Err(incomplete());
            }
            self.next = match (page["hasMore"].as_bool(), page.get("nextPageCursor")) {
                (Some(false), None | Some(Value::Null)) => None,
                (Some(true), Some(Value::String(cursor)))
                    if (1..=512).contains(&cursor.len())
                        && self.seen.len() + 1 < MAX_PAGES
                        && self.seen.insert(cursor.clone()) =>
                {
                    Some(cursor.clone())
                }
                _ => return Err(incomplete()),
            };
        }
        Ok(page)
    }
}

impl WasmMlsClient {
    pub(crate) async fn prepare_subscription_ticket_impl(&self) -> Result<Value, MLSError> {
        let (session_token, canonical_dev_id) = self.require_live_session()?;
        let (signer, auth_gen) = self.load_enrolled_signer_and_auth_gen()?;
        let session = SyncSessionContext {
            session_token: &session_token,
            canonical_dev_id: &canonical_dev_id,
            signer: &signer,
            auth_gen,
        };
        let mut setup = SubscriptionSetup {
            generation: self.service_auth_pool.borrow().generation(),
            snapshot: None,
        };
        self.sync_pass(&std::cell::Cell::new(false), true, Some(&mut setup))
            .await?;
        let sid = setup
            .snapshot
            .as_ref()
            .ok_or_else(incomplete)?
            .inventory_session_id
            .clone();
        // Recovery inbox entries are hints, not authority to acknowledge or mutate a
        // request. As on native, full sync handles recovery using verified room state.
        let mut pages = InventoryPages::new(Some(&mut setup));
        loop {
            let page = pages.read(self, &session, RECOVERY, Some(&sid)).await?;
            if page["items"]
                .as_array()
                .ok_or_else(incomplete)?
                .iter()
                .any(|hint| hint["conversationId"].as_str().is_none_or(str::is_empty))
            {
                return Err(incomplete());
            }
            if !pages.has_more() {
                break;
            }
        }
        setup.check_current(self)?;
        let snapshot = setup.snapshot.as_ref().ok_or_else(incomplete)?;
        let cursor = &snapshot.snapshot_event_cursor;
        let query = chat_wire::canonical_query_string(&[
            ("eventCursor", cursor),
            ("inventorySessionId", &sid),
        ]);
        let body = serde_json::to_vec(&json!({
            "actorDeviceId": canonical_dev_id,
            "inventorySessionId": sid,
            "eventCursor": cursor,
            "supportedProtocolVersions": ["1", "2"],
        }))
        .map_err(|e| MLSError::Internal(e.to_string()))?;
        let jwt = self.mint_ds_auth_token(&session_token, TICKET).await?;
        setup.check_current(self)?;
        let headers = chat_wire::build_chat_read_headers(
            TICKET,
            &query,
            &self.account_did,
            &canonical_dev_id,
            &signer,
            now_ms(),
        )?;
        let mut req = self
            .http
            .post(format!("{}/xrpc/{TICKET}", self.ds_base()))
            .bearer_auth(&jwt)
            .header("Content-Type", "application/json")
            .body(body);
        for h in headers {
            req = req.header(&h.name, &h.value);
        }
        let response = send_bounded_http(
            req,
            16_384,
            crate::security_policy::MAX_HTTP_ERROR_EXCERPT_BYTES,
            crate::security_policy::DEFAULT_HTTP_TIMEOUT_MS,
        )
        .await
        .map_err(|e| MLSError::Internal(format!("POST {TICKET} failed: {e}")))?;
        setup.check_current(self)?;
        if !(200..300).contains(&response.status) {
            let body = serde_json::from_slice::<Value>(&response.body).unwrap_or_default();
            let code = body["error"]
                .as_str()
                .filter(|code| code.len() <= 64 && code.bytes().all(|b| b.is_ascii_alphanumeric()))
                .unwrap_or("InvalidResponse");
            let retry = crate::security_policy::parse_clamped_retry_after_secs(
                response
                    .headers
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
                    .map(|(_, value)| value.as_str()),
            );
            let mut error = json!({"error": code});
            if let Some(seconds) = retry {
                error["retryAfterSeconds"] = seconds.into();
            }
            return Err(MLSError::Internal(format!(
                "POST {TICKET} returned HTTP {}: {error}",
                response.status
            )));
        }
        let mut out: Value = serde_json::from_slice(&response.body)
            .map_err(|_| MLSError::Internal("invalid subscription ticket response".into()))?;
        if out.get("inventoryScope") != snapshot.inventory_scope.as_ref()
            || out.get("eventCursor").is_some_and(|value| value != cursor)
        {
            return Err(mismatch());
        }
        if ["ticket", "endpoint", "expiresAt"]
            .iter()
            .any(|key| out[*key].as_str().is_none_or(str::is_empty))
        {
            return Err(MLSError::Internal(
                "incomplete subscription ticket response".into(),
            ));
        }
        out["eventCursor"] = Value::String(cursor.clone());
        Ok(out)
    }
}

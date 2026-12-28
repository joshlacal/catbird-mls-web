//! Shared `WasmMlsClient`, OPFS account DB, OpenMLS credential, and enrollment helpers.
#![allow(dead_code)]

use std::rc::Rc;

use catbird_mls::client::REQUIRED_LABYRINTH_OAUTH_SCOPES;
use catbird_mls::storage::driver_wasm::{WasmAccountDb, WasmSqlBackend as _};
use catbird_mls_web::{SqliteConn, WasmMlsClient};
use openmls::prelude::{
    BasicCredential, Capabilities, CredentialType, CredentialWithKey, ProtocolVersion,
};
use openmls_basic_credential::SignatureKeyPair;
use sha2::{Digest, Sha256};
use wasm_bindgen::JsValue;

use super::{CIPHERSUITE, DEFAULT_DS_URL, DEFAULT_PDS_URL, DEFAULT_SEQUENCER};

pub type AccountDb = WasmAccountDb<Rc<SqliteConn>>;

pub fn did(name: &str) -> String {
    format!("did:plc:{name:a<24}")
}

pub fn db_key() -> String {
    "ab".repeat(32)
}

pub fn account_db_path(did: &str) -> String {
    format!(
        "catbird-mls/{}.db",
        hex::encode(Sha256::digest(did.as_bytes()))
    )
}

pub fn device_db_path(did: &str, device_id: &str) -> String {
    format!(
        "catbird-mls/{}-{device_id}.db",
        hex::encode(Sha256::digest(did.as_bytes()))
    )
}

/// Open the account database a closed client left behind at the default per-account path.
pub fn account_db(did: &str) -> AccountDb {
    WasmAccountDb::new(Rc::new(
        SqliteConn::open(&account_db_path(did), &db_key()).unwrap(),
    ))
}

/// Open a per-device account database at `device_db_path(did, device_id)`.
pub fn account_db_for_device(did: &str, device_id: &str) -> AccountDb {
    WasmAccountDb::new(Rc::new(
        SqliteConn::open(&device_db_path(did, device_id), &db_key()).unwrap(),
    ))
}

pub fn device_signer(db: &AccountDb) -> SignatureKeyPair {
    let raw = db
        .backend()
        .get_labyrinth_state("device_signer_json")
        .unwrap();
    serde_json::from_slice(&raw.expect("enrolled signer")).unwrap()
}

pub fn credential(did: &str, device_id: &str, signer: &SignatureKeyPair) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(format!("{did}#{device_id}").into_bytes()).into(),
        signature_key: signer.public().into(),
    }
}

pub fn capabilities() -> Capabilities {
    Capabilities::new(
        Some(&[ProtocolVersion::Mls10]),
        Some(&[CIPHERSUITE]),
        Some(&[]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

pub async fn open_client_with(
    did: &str,
    device_id: &str,
    home_ds_did: &str,
    ds_url: &str,
    pds_url: &str,
    auth_token: &str,
) -> WasmMlsClient {
    let client = WasmMlsClient::open_async(
        did.into(),
        device_id.into(),
        home_ds_did.into(),
        ds_url.into(),
        pds_url.into(),
        db_key(),
    )
    .await
    .unwrap();
    client.set_auth_token(Some(auth_token.into()));
    client
}

pub async fn open_client_at_home(did: &str, device_id: &str, home_ds_did: &str) -> WasmMlsClient {
    open_client_with(
        did,
        device_id,
        home_ds_did,
        DEFAULT_DS_URL,
        DEFAULT_PDS_URL,
        "session",
    )
    .await
}

pub async fn open_client(did: &str, device_id: &str) -> WasmMlsClient {
    open_client_at_home(did, device_id, DEFAULT_SEQUENCER).await
}

#[allow(clippy::too_many_arguments)]
pub async fn open_client_with_db_path(
    did: &str,
    device_id: &str,
    home_ds_did: &str,
    ds_url: &str,
    pds_url: &str,
    auth_token: &str,
    db_path: &str,
) -> WasmMlsClient {
    let client = WasmMlsClient::open_with_db_path_async(
        did.into(),
        device_id.into(),
        home_ds_did.into(),
        ds_url.into(),
        pds_url.into(),
        db_key(),
        db_path,
    )
    .await
    .unwrap();
    client.set_auth_token(Some(auth_token.into()));
    client
}

pub async fn enroll_client(client: &WasmMlsClient) -> JsValue {
    let scopes = serde_wasm_bindgen::to_value(&REQUIRED_LABYRINTH_OAUTH_SCOPES).unwrap();
    client.enroll_device(true, scopes).await.unwrap()
}

/// Enroll `did#device_id` at `home_ds_did`, then close its client.
pub async fn enroll_at_home(did: &str, device_id: &str, home_ds_did: &str) {
    let client = open_client_at_home(did, device_id, home_ds_did).await;
    enroll_client(&client).await;
}

/// Enroll `did#device_id` at the default sequencer, then close its client.
pub async fn enroll(did: &str, device_id: &str) {
    enroll_at_home(did, device_id, DEFAULT_SEQUENCER).await;
}

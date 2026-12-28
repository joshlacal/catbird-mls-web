//! Shared helpers for browser WASM integration test suites (`wasm32-unknown-unknown`).
#![cfg(target_arch = "wasm32")]
#![allow(dead_code)]

pub mod client;
pub mod fetch;
pub mod pds;
pub mod receipt;

pub const DEFAULT_SEQUENCER: &str = "did:web:ds.catbird.test";
pub const DEFAULT_DS_URL: &str = "https://ds.catbird.test";
pub const DEFAULT_PDS_URL: &str = "https://pds.catbird.test";
pub const CIPHERSUITE: openmls::prelude::Ciphersuite = catbird_mls_web::CIPHERSUITE;

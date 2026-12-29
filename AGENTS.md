# AGENTS.md

Engineering and coding-agent guidelines for `catbird-mls-web` (`CLAUDE.md` delegates directly to `@AGENTS.md`).

## Overview

`WasmMlsClient` is the default browser client. It runs in a dedicated worker and uses shared Rust chat, storage and archive code from `catbird-mls`. This crate supplies the browser database, network and authentication adapters and the JavaScript API for conversations, sync and backup.

- `Cargo.toml` builds both `cdylib` and `rlib` for the WebAssembly package and its test harness.
- The WASM target enables `catbird_mls` (`features = ["browser"]`), `labyrinth` (`features = ["space"]`), `labyrinth-protocol`, `atproto-spaces`, and pure-Rust `petrel` / `petrel-core` (`features = ["wasm"]`, replacing `jacquard`) on `wasm32-unknown-unknown`. The default web build leaves simulation (`sim`) and planted bugs off.
- History backup and recovery use the clean-slate **Partridge** wire/lexicon namespace (`blue.catbird.partridge.*`, `#26`) and 5-plane `mls-ds` decoupling (`CB-44`–`CB-48`: owner-authority conversation shards, `#labyrinth_witness`, `#labyrinth_recovery` with `RecoveryCustodianBinding`, and offline `SequencerReceiptKeyBinding` verification).

## Build

Requires `wasm-pack` and the `wasm32-unknown-unknown` target (pinned in `rust-toolchain.toml`).

```bash
./build.sh               # release — wasm-pack build --release, then wasm-opt -Oz if available (pkg/)
./build.sh --conformance # release + golden-conformance feature (pkg-conformance/)
./build-dev.sh           # dev — wasm-pack build --dev (faster, debug symbols)
./test-native.sh         # native crate smoke tests; WASM-only dependencies excluded
./test-wasm.sh           # wasm-bindgen tests in headless Firefox
./test-tooling-config.sh # guard against Unix-only global Cargo overrides
```

Both emit to `pkg/` (gitignored, regenerated from source). `build.sh` runs `wasm-opt -Oz` only if `wasm-opt` is on `PATH` and skips that final pass otherwise; install binaryen for size-sensitive builds.

Fast iteration without producing a package:

```bash
AR_wasm32_unknown_unknown="$PWD/build-tools/wasm-ar" \
cargo check --target wasm32-unknown-unknown       # Unix type-check only
cargo test --lib                                      # non-wasm unit tests
./test-wasm.sh                                      # wasm-bindgen-test (archiver configured)
```

The Unix WASM build/test scripts route `AR_wasm32_unknown_unknown` through
`build-tools/wasm-ar`. This keeps `sqlite-wasm-rs` from invoking a broken
toolchain-manager `~/.swiftly/bin/llvm-ar` shim; the probe selects LLVM tools
from the active Rust toolchain or another installed Rust toolchain. There is
no unconditional `.cargo/config.toml` override, preserving Cargo's native
Windows archiver default. `test-tooling-config.sh` guards this invariant. The
`sqlite-wasm-rs` and shared `catbird_mls` crates are declared only for
`wasm32`, keeping native smoke tests from pulling in `audiopus_sys` or CMake.

If a transitive dep pulls `audiopus_sys` (or any CMake 4.x policy error like `CMP0114`), prefix with `CMAKE_POLICY_VERSION_MINIMUM=3.5` (see workspace AGENTS.md backlog item N2).

## WASM API Surface

The generated `pkg/catbird_mls_web.d.ts` is the **single source of truth** for the JS/TS contract. There is no hand-written `.d.ts` shim. Regenerate it by rebuilding — never hand-edit `pkg/`.

### Default helper exports

In addition to `WasmMlsClient`, the default package exports selected flat helpers in `src/lib.rs` and `src/browser_exports.rs`: `init` (`#[wasm_bindgen(start)]` panic hook), `catbird_mls_ping()`, `catbird_mls_chat_data_generation()`, `catbird_mls_ciphersuite_name()`, `catbird_mls_release_opfs_lock()`, `catbird_mls_configure_public_api(base_url, proxy_did)`, `catbird_mls_set_auth(did, token)`, `catbird_mls_clear_auth()`, `catbird_mls_get_profiles`, `catbird_mls_search_users`, and `catbird_mls_check_opt_in_status`.

### Default browser client (`WasmMlsClient`)

- **Modules:** `src/wasm_client.rs`, `wasm_client_mutations.rs`, `wasm_client_sync.rs`, `wasm_client_c33.rs`, `wasm_client_invite_links.rs`, `wasm_archive.rs`, `wasm_archive_space.rs`.
- **Key exports:** `openAsync`, `bindPetrelAuth`, `setAuthToken`, `evaluateSpacesEligibility`, `enrollDevice` (idempotent; writes PDS device/declaration records only after `mls-ds` confirms key match), conversation/message/member/invite-link mutations, `C33` direct-request prepare/publish/accept/decline, `acknowledgeEntriesUpTo`, post-OAuth stateless QR Partridge handoff, and Partridge backup/recovery (`labyrinthStatus`, `flushLabyrinthQueue`, `setupRecoveryCode`, `restoreWithRecoveryCode` with dual-proof `recoveryChainProof`, `revokeDevice` with durable `web.unfinished_device_removals` cleanup).
- **Core invariants (full transition-by-transition specification in [`docs/WASM_CLIENT_CONTRACT.md`](docs/WASM_CLIENT_CONTRACT.md)):**
  - **Fail-closed inputs & auth:** Non-UUIDv4 IDs (`Invalid input`), missing auth token (`Invalid state`), or missing local group (`Group not found`) fail before any local or DS effect; receiptless queued rows are never written.
  - **Pre-HTTP encrypted `account_meta` journals:** Non-`C33` `createGroup` (`group_creation:{opId}`), `C33` 1:1 requests (`direct_request_creation:{peerDid}`), `sendMessage` (`send_counter:{convoId}` + `application_send:{convoId}:{msgId}`; at most one fresh-counter re-encrypt on `StaleSend`), Commit transitions (`commit_transition:{convoId}:{txId}`), and closes (`conversation_close:{convoId}`) journal exact signed bytes before HTTP.
  - **Receipt-gated `sync()`:** Every entry verifies its `I13` receipt under its own `kid`, PDS-authorized leaf/device signature, and `chat_wire::steps_from_local` / `apply_roster_effects` before advancing cursors or acknowledgements. Isolated per-conversation failures return `MLSError::SyncIncomplete`. External commits and `force_rejoin` are never used.
  - **Partridge OAuth & 5-plane archive (`blue.catbird.partridge.*`, `CB-44`–`CB-48`):** Eligibility checks `catbird_mls::REQUIRED_LABYRINTH_OAUTH_SCOPES` (rejecting retired `labyrinth` or wildcard Space grants). `flushLabyrinthQueue` writes `blue.catbird.partridge.{mek,batch}` to owner-authority conversation shards only when PDS CAR `mailboxKeys` and `#labyrinth_witness` agree.

## Browser OPFS SQLite VFS, Worker Safety & Consumers

`WasmMlsClient.openAsync` opens the account's encrypted OPFS SQLite database inside a dedicated Web Worker (`sqlite-wasm-rs` `0.6.3` with `sqlite3mc` ChaCha20 encryption + `sqlite-wasm-vfs` `0.3.0` `sahpool` Synchronous Access Handle pool, requiring zero `SharedArrayBuffer`). The client uses `src/sqlite_conn.rs` and `src/mls_storage.rs` for storage, `src/wasm_client_sync.rs` for sync, and `src/wasm_auth.rs` for Petrel authentication. The integration example and sync methods are in the [README](README.md#open-the-browser-client).

- **`+atomics` compile-time guard & FFI safety (`52c1a45db6fe`):** The C SQLite amalgamation and OPFS `sahpool` handles in `sqlite-wasm-rs` assume single-threaded Web Worker execution without locking. `src/sqlite_conn.rs` and `src/mls_storage.rs` harden every `unsafe` SQLite/OPFS FFI call, enforce RAII statement finalization so early returns never leak `sqlite3_stmt` handles, and gate `wasm32` `Send`/`Sync` implementations behind `#[cfg(not(target_feature = "atomics"))]`. Compiling with `-C target-feature=+atomics` (multi-threaded `SharedArrayBuffer` WASM) fails at compile time rather than permitting unsound cross-worker aliasing.
- **OPFS 512B torn-sector & `worker.terminate()` crash verification (`#25`):** `tests/opfs_torn_sector_recovery.rs` and `tests/opfs_worker_terminate.rs` interpose a fault-injecting OPFS VFS hook exercising 512-byte torn-sector writes, post-spill multi-chunk rollback-journal tears, and abrupt `worker.terminate()` shutdowns, proving SQLite journal rollback and `account_meta` / `openmls_kv` durability on reopen.

catmos runs the client in `src/lib/mls-worker.ts`. Its Vite config and TypeScript paths prefer the sibling `catbird-mls-web/pkg` build and fall back to the bundled `catmos/src/lib/wasm-pkg` copy. After changing the Rust interface, rebuild the package and run `npm run check` from catmos.

## Gotchas

- **Storage context.** The OPFS synchronous access-handle pool needs a dedicated worker. It uses no shared array buffer.
- **Schema changes.** Check the shared Petrel types and their source lexicons when the WASM build reports a field mismatch. Regenerate the owning schema package before updating call sites.
- **No state portability with desktop.** Web uses OPFS-backed SQLite; catmos desktop uses native SQLCipher. The field-level envelope crypto is wire-compatible, but the on-disk databases are not interchangeable. Document any divergence you find.
- **Old storage.** `openAsync` performs a best-effort cleanup of the old IndexedDB credential stores. After a pre-cutover SQLite reset, `localStateWasReset` lets the host explain why the account must enroll again.
- **Media.** The default client exposes encrypted attachment upload, download and send methods. Native Opus encoding is outside the WASM build.
- **getrandom triple-pin.** `Cargo.toml` declares `getrandom` 0.2 (`js`), 0.3 and 0.4 (`wasm_js`) under aliases so Cargo unifies WASM RNG features across semver-incompatible versions pulled by `hpke-rs`/`rand`. Don't remove these.
- `wasm-pack` always runs its bundled `wasm-opt`; a missing `wasm-opt` on `PATH` only skips `build.sh`'s extra `-Oz` pass — install binaryen for size-sensitive builds.
- `~/.cargo/bin/cargo` and `rustc` may be direct symlinks to the stable toolchain rather than rustup proxies, which silently ignores `rust-toolchain.toml`. Put `~/.rustup/toolchains/1.99.1-aarch64-apple-darwin/bin` first on `PATH` (or use `rustup run 1.99.1 …`) and confirm with `cargo --version`.
- **Contract provenance.** After syncing the schema and fixtures or rebuilding a consumer copy, verify the source revisions and output hashes as described in the [README](README.md#contract-artifacts).
- **Browser & host verification (`main`).** `./test-native.sh` runs native protocol, security-policy (raster image MIME allowlist, `I4` device approval, fail-closed transition guards `#22`/`#23`), and `provenance` checks without compiling WASM-only C dependencies. CI runs both. `./test-wasm.sh` executes the `wasm-bindgen-test` suites in headless Firefox, including `opfs_storage`, `opfs_torn_sector_recovery`, `opfs_worker_terminate`, `web_archive` (serving DID documents, CARv1 `com.atproto.sync.getRecord` proofs, and `#labyrinth_witness` fixtures), `leaf_recovery`, `c33_custody`, `send_order`, `space_uri_rewrite`, and `wave2_wasm_exports`. The golden-transcript test in `wave2_wasm_exports` needs an unpublished `catbird-sim` checkout and `--features catbird-sim-fixtures`, so CI skips it.
- **Browser test runs.** One page load runs a whole test binary and a panic poisons the tests after it, so rerun the first failure alone (`test-wasm.sh` shows how). Unoptimized frames overflow the default 1 MiB WASM stack, which looks like `RuntimeError: index out of bounds`; `test-wasm.sh` links the tests with 8 MiB.
- **`wasm-bindgen` bumps.** CI downloads the test runner by version and SHA-256 (`WASM_BINDGEN_*` in `.github/workflows/ci.yml`). Update both with `Cargo.lock`.

## Coding Style

- Enable tracked pre-commit hooks once per clone: `git config core.hooksPath .githooks`. The hook runs `cargo fmt --check` and wasm32 Clippy whenever `.rs` or `Cargo.toml` files are staged.
- Manual check command: `cargo fmt --check` + `AR_wasm32_unknown_unknown="$PWD/build-tools/wasm-ar" cargo clippy --locked --target wasm32-unknown-unknown --all-targets -- -D warnings` before committing.
- WASM is single-threaded: prefer `Rc`/`RefCell`/`thread_local!` over `Arc`/`Mutex`; never block the JS event loop.
- Keep this crate a thin adapter — push shared logic into `catbird-mls`.
- Errors cross the boundary as `JsValue` (string); use the `js_err!` macro in `lib.rs`.
- Adapter modules implement orchestrator traits — match those signatures exactly rather than inventing parallel surfaces.

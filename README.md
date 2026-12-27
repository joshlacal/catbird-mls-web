# catbird-mls-web

Browser `wasm32-unknown-unknown` package exposing `WasmMlsClient` to enroll a browser device, synchronize post-quantum MLS (`0x0010`) conversations, and archive encrypted history to Partridge (`blue.catbird.partridge.*`) over AT Protocol Spaces. `WasmMlsClient` runs inside a dedicated Web Worker backed by an encrypted Origin Private File System (OPFS) SQLite VFS with zero `SharedArrayBuffer` requirement.

## Documentation

Rust API documentation: <https://joshlacal.github.io/catbird-mls-web/> (rustdoc, rebuilt from `main`; start at `catbird_mls_web`).

## Architecture Highlights

- **Post-quantum MLS (`0x0010`) & pure-WASM Petrel Rust stack:** Uses OpenMLS `=0.10.0-rc.1` (`MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, `0x0010`) alongside pure-Rust `petrel` and `petrel-core` (`features = ["wasm"]`, replacing `jacquard`) and `atproto-spaces` compiled directly for `wasm32-unknown-unknown`.
- **Partridge cutover (`#26`, `blue.catbird.partridge.*`) & 5-plane decoupling (`CB-44`–`CB-48`):** The current delivery server retains compatibility routes. Browser history flushes write transport-authenticated `blue.catbird.partridge.*` records into owner-authority conversation shards (`at:space/{writerDid}/blue.catbird.partridge.conversation/{id}-{gen}`), cross-check peer PDS CAR `mailboxKeys` against standalone `#labyrinth_witness` (`labyrinth-witness`, `CB-47`), authenticate v3 recovery share custody via `RecoveryCustodianBinding` (`#labyrinth_recovery`, `CB-48`), anchor dual-proof `recoveryChainProof` against a local pin or trusted MLS leaf, and export post-OAuth stateless QR Partridge handoff helpers.
- **OPFS-backed encrypted SQLite VFS & `+atomics` safety guard:** Persists per-account state via `sqlite-wasm-rs` (`0.6.3`, `sqlite3mc` ChaCha20 encryption) and `sqlite-wasm-vfs` (`0.3.0`, `sahpool` Synchronous Access Handle pool) in a dedicated Web Worker. `src/sqlite_conn.rs` and `src/mls_storage.rs` harden the C SQLite/OPFS `unsafe` FFI boundary, close prepared-statement leaks, and enforce a compile-time `#[cfg(not(target_feature = "atomics"))]` guard on `wasm32` `Send`/`Sync` impls so multi-threaded `+atomics` builds cannot silently violate single-threaded worker handle invariants.
- **OPFS 512B torn-sector & `worker.terminate()` crash recovery (`#25`):** Headless browser tests (`tests/opfs_torn_sector_recovery.rs`, `tests/opfs_worker_terminate.rs`) inject 512-byte torn-sector writes, post-spill multi-chunk rollback-journal tears, and abrupt `worker.terminate()` kills to prove transactional recovery on reopen.

## Build and test

Install `wasm-pack` and use the Rust toolchain and target pinned in `rust-toolchain.toml`. Place `catbird-mls`, `catbird-atproto`, `labyrinth`, `Petrel` and `PetrelCatbird` beside this checkout so Cargo resolves its path dependencies. Browser tests run in headless Firefox.

```bash
./build.sh               # release (wasm-pack --release + wasm-opt -Oz if available)
./build-dev.sh           # dev (faster, debug symbols)
./test-native.sh         # host crate smoke & provenance tests; WASM-only deps excluded
./test-wasm.sh           # wasm-bindgen tests in headless Firefox (incl. OPFS torn-sector & worker.terminate)
./test-tooling-config.sh # guard against Unix-only global Cargo archiver overrides
```

The Unix WASM build/test scripts inject a target-local archiver probe (`build-tools/wasm-ar`) for `wasm32-unknown-unknown` to avoid broken toolchain-manager shims such as `~/.swiftly/bin/llvm-ar` while keeping `.cargo/config.toml` free of platform-specific archiver overrides. Both `sqlite-wasm-rs` and `catbird_mls` (`features = ["browser"]`) are `wasm32`-target-only dependencies so host smoke tests never compile the OPFS C amalgamation, `audiopus_sys`, or CMake.

Both build scripts write JavaScript, WebAssembly and TypeScript declarations to `pkg/`. Check the generated `pkg/catbird_mls_web.d.ts` for the authoritative JS/TS signatures.

### Standalone Chromium browser runtime suites

The standalone `.mjs` browser suites (`tests/package-runtime.mjs`, `tests/c29-browser-transport.mjs`, `tests/f60-reload-list-conversations.mjs`, `tests/f63-sender-acceptance-sync.mjs`, and `tests/owner-reload-accounts.mjs`) exercise the built `pkg/` artifact in headless Chromium without requiring a sibling `catmos` checkout:

```bash
npm ci
npx playwright install chromium
./build-dev.sh          # or ./build.sh
npm run test:browser
```

## Enrollment, chat and history

The default client uses OpenMLS `0.10.0-rc.1` (`0x0010`) with storage generation `2026-12-pq0010`. When the client opens an incompatible pre-cutover database, it resets that local database and surfaces `localStateWasReset()` so the host UI can notify the user.

Before enrollment, check whether the account's PDS (or `#atproto_spaces` declaration) supports Spaces and whether the OAuth session holds the required `blue.catbird.partridge.*` scopes. `evaluateSpacesEligibility` enforces `catbird_mls::REQUIRED_LABYRINTH_OAUTH_SCOPES`; sessions holding only retired `blue.catbird.labyrinth.*` or default-action grants report missing scopes and must re-authorize. Retrying `enrollDevice` after a lost response preserves the generated signer and resumes enrollment idempotently.

An enrolled client sends and receives encrypted messages, manages C33 direct requests and fragment-isolated encrypted group invite links, flushes encrypted history to Partridge, and supports 40-character `GF(32)` recovery codes, WebAuthn Passkey PRF, 6-digit `CPace + ML-KEM-768` OTC pairing, and stateless QR handoff.

Once a browser has a verified mailbox snapshot, new group leaves and key packages carry the minimum mailbox key version (extension `0xFF02`). An unenrolled device can create a leaf without a snapshot. A corrupt snapshot stops publication. Before distributing a history key, the browser checks each recipient’s mailbox against available evidence from active groups, the local database and stored witness observations.

New version 6 archive records bind the original sender and the signed delivery receipt to the conversation Space. The reader still accepts version 4 and 5 records. A reset that moves a conversation to another delivery service requires an active administrator’s signature, the successor service’s receipt and the next sequencer term (the counter for service changes). The browser updates the conversation’s service and Space together as it retires its old group membership.

## Contract artifacts

The strict chat schema (`src/generated/blue.catbird.chat.defs.json`) and signing/contract vector fixtures are synced verbatim from `catbird-mls`. `tests/fixtures/chat-artifact-provenance.json` records the source commits and SHA-256 digests, and `cargo test --test provenance` fails on any drift. After a `catbird-mls` or `labyrinth` contract change, re-sync and rebuild:

```bash
python3 scripts/sync-chat-artifacts.py --core-revision <catbird-mls revision>
./build.sh
python3 scripts/check-pkg-provenance.py
```

`check-pkg-provenance.py` verifies every built `pkg/` digest and confirms all five sibling checkouts (`catbird-mls`, `labyrinth`, `catbird-atproto`, `Petrel`, `PetrelCatbird`) are clean at their recorded revisions. The browser build compiles `catbird_mls` with `default-features = false, features = ["browser"]` (`labyrinth` on, `sim` off), so `buggify!` compiles to `false` and planted bugs cannot activate.

To verify the vendored files and the recorded core revision in a Jujutsu workspace without rewriting anything, run `python3 scripts/sync-chat-artifacts.py --check`. To verify the built package and all five sibling revisions, run `python3 scripts/check-pkg-provenance.py`.

## Open the browser client

Run `WasmMlsClient` inside a dedicated Web Worker. Pass the account DID, a stable UUIDv4 device ID, the home delivery service DID and URL, the account's PDS URL, and the persistent 256-bit database key as hex. Bind the signed-in Petrel auth client and pass the scopes actually granted to the session:

```js
import init, { WasmMlsClient } from "./pkg/catbird_mls_web.js";

await init();
const client = await WasmMlsClient.openAsync(
  accountDid, deviceId, homeDsDid, homeDsEndpoint, pdsEndpoint, dbKeyHex
);
client.bindPetrelAuth(authClient);
const eligibility = client.evaluateSpacesEligibility(pdsSupportsSpaces, grantedScopes);
if (eligibility.eligible) {
  await client.enrollDevice(pdsSupportsSpaces, grantedScopes);
  await client.sync();
}
```

For subsequent updates, call `syncForPoll()` for account inventory, `syncJoinedConversations()` for entry updates across joined rooms, or `syncConversation(conversationId)` for an active room. Forward page visibility events to the worker if the host schedules foreground catch-up.

The flat `catbird_mls_start_background_tasks` timer and `catbird_mls_run_deferred_recovery` entry points belong to the optional `legacy-orchestrator` feature; default builds use `WasmMlsClient`.

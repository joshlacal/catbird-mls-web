# catbird-mls-web

Use `WasmMlsClient` to enroll a browser device, sync encrypted conversations and back up their history. The WebAssembly package runs in a dedicated worker.

## Documentation

Rust API documentation: <https://joshlacal.github.io/catbird-mls-web/> (rustdoc, rebuilt from `main`; start at `catbird_mls_web`).

## Build and test

Install `wasm-pack` and use the Rust toolchain and target pinned in `rust-toolchain.toml`. Place `catbird-mls`, `catbird-atproto`, `labyrinth`, `Petrel` and `PetrelCatbird` beside this checkout so Cargo can resolve its path dependencies. Browser tests use Firefox.

```bash
./build.sh        # release (with wasm-opt if available)
./build-dev.sh    # dev (faster, debug symbols)
./test-native.sh  # host crate smoke tests; WASM-only dependencies excluded
./test-wasm.sh    # wasm-bindgen tests in headless Firefox
```

The Unix WASM build/test scripts inject a target-local archiver probe for
`wasm32-unknown-unknown`. This avoids relying on a toolchain-manager shim such
as `~/.swiftly/bin/llvm-ar`; `build-tools/wasm-ar` selects a usable LLVM
archiver from the active Rust toolchain or another installed Rust toolchain.
There is no unconditional `.cargo/config.toml` archiver override, so native
Windows Cargo builds retain Cargo's platform default. Run
`./test-tooling-config.sh` to check this invariant.
The encrypted `sqlite-wasm-rs` dependency and shared `catbird_mls` adapter are
WASM-target-only. This keeps host smoke tests from building the OPFS SQLite
amalgamation, native Opus, or its CMake dependency at all.

Both build scripts write JavaScript, WebAssembly and TypeScript declarations to `pkg/`. Check the generated `catbird_mls_web.d.ts` for the signatures in your build.

## Enrollment, chat and history

The default client uses OpenMLS `0.10.0-rc.1` and hybrid ciphersuite `0x0010`. Its storage generation is `2026-12-pq0010`. When the client opens an incompatible pre-cutover database, it resets that local database. Call `localStateWasReset()` to tell the user when that happened.

Before enrollment, check whether the account’s personal data server (PDS) supports Spaces and whether the OAuth session has the required Labyrinth scopes. `evaluateSpacesEligibility` uses the same `REQUIRED_LABYRINTH_OAUTH_SCOPES` list as the Rust client. The retired mailbox and conversation scopes lack the required explicit actions and collections. Ask the user to authorize the current scopes if eligibility reports them missing. Retrying `enrollDevice` after a lost response preserves the signer and resumes enrollment.

An enrolled client can send and receive messages, manage direct requests and encrypted group invite links, and flush encrypted history to Labyrinth. Recovery supports recovery codes, passkey PRF and six-digit pairing.

Once a browser has a verified mailbox snapshot, new group leaves and key packages carry the minimum mailbox key version (extension `0xFF02`). An unenrolled device can create a leaf without a snapshot. A corrupt snapshot stops publication. Before distributing a history key, the browser checks each recipient’s mailbox against available evidence from active groups, the local database and stored witness observations.

New version 6 archive records bind the original sender and the signed delivery receipt to the conversation Space. The reader still accepts version 4 and 5 records. A reset that moves a conversation to another delivery service requires an active administrator’s signature, the successor service’s receipt and the next sequencer term (the counter for service changes). The browser updates the conversation’s service and Space together as it retires its old group membership.

## Contract artifacts

The strict chat schema (`src/generated/blue.catbird.chat.defs.json`) and the signing/contract vector fixtures are copied verbatim from `catbird-mls`. `tests/fixtures/chat-artifact-provenance.json` records the source commit and hashes, and `cargo test --test provenance` fails on any drift from the sibling. After a `catbird-mls` contract change, re-sync and rebuild:

```bash
python3 scripts/sync-chat-artifacts.py --core-revision <catbird-mls revision>
./build.sh
```

The same fixture's `wasmPackage` entry records which `catbird-mls`, `labyrinth`, `catbird-atproto`, `Petrel` and `PetrelCatbird` commits the local `pkg/` was built from and the SHA-256 of each built file; update it after every `./build.sh` and confirm with `python3 scripts/check-pkg-provenance.py`, which checks the file hashes and that the five sibling checkouts are clean and still at the recorded commits. `pkg/` is not a published or release-qualified artifact; re-sync and rebuild after any source change. The browser build uses `catbird_mls` with `default-features = false, features = ["browser"]` (Labyrinth on, `sim` off), so `buggify!` is `false` and planted bugs cannot activate.

To verify the vendored files and the recorded core revision in a Jujutsu workspace without rewriting anything, run `python3 scripts/sync-chat-artifacts.py --check`. To verify the built package and all five sibling revisions, run `python3 scripts/check-pkg-provenance.py`.

## Open the browser client

Run `WasmMlsClient` inside a dedicated Web Worker. It stores the account’s encrypted SQLite database in the origin-private file system (OPFS). Pass the account DID, a stable UUIDv4 device ID, the home delivery service DID and URL, the account’s PDS URL, and the persistent database key as hex. The host app supplies the signed-in Petrel session and the scopes that session actually received.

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

For subsequent updates, call `syncForPoll()` for account inventory, `syncJoinedConversations()` for entry updates across joined rooms, or `syncConversation(conversationId)` for an active room. After sync, read the updated conversation and message lists. If the app schedules work on tab visibility changes, forward the event from the page to the worker that owns the client.

The flat `catbird_mls_start_background_tasks` timer and `catbird_mls_run_deferred_recovery` entry points belong to the optional `legacy-orchestrator` feature. The default build uses the client methods above.

//! Browser tests for bounded concurrent chunking in `catbird_mls_get_profiles`.
//!
//! Covers requests with more than 25 actors, bounded concurrency (at most 3
//! chunks in flight simultaneously), deterministic output order when chunks
//! resolve out of order, and error propagation when a chunk fails.
#![cfg(target_arch = "wasm32")]

use catbird_mls_web::catbird_mls_get_profiles;
use js_sys::Array;
use serde::Deserialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileView {
    did: String,
    handle: String,
    display_name: Option<String>,
    avatar: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FetchStats {
    total_requests: usize,
    max_in_flight: usize,
    chunk_sizes: Vec<usize>,
    completion_order: Vec<usize>,
}

#[wasm_bindgen(inline_js = r#"
let originalFetch;
let state;

function makeResponse(url, body, status = 200) {
  const resp = new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
  Object.defineProperty(resp, 'url', { value: url });
  return resp;
}

function buildProfilesPayload(actors) {
  return {
    profiles: actors.map((did) => ({
      did,
      handle: `${did.replace('did:plc:', '')}.bsky.social`,
      displayName: `Display ${did}`,
      avatar: `https://cdn.bsky.app/avatar/${did}.jpg`,
    })),
  };
}

export function installProfileFetchMock(failChunkIndex, failStatus) {
  originalFetch = globalThis.fetch;
  const runState = {
    totalRequests: 0,
    inFlight: 0,
    maxInFlight: 0,
    chunkSizes: [],
    completionOrder: [],
    wave1: [],
    wave2: [],
    timers: [],
    restored: false,
  };
  state = runState;

  const schedule = (fn, delayMs) => {
    const id = setTimeout(() => {
      if (runState.restored) return;
      fn();
    }, delayMs);
    runState.timers.push(id);
  };

  const releaseDeferred = (entry) => {
    runState.inFlight -= 1;
    runState.completionOrder.push(entry.index);
    if (failChunkIndex >= 0 && entry.index === failChunkIndex) {
      entry.resolve(makeResponse(entry.url, { error: 'UpstreamFailure' }, failStatus));
    } else {
      entry.resolve(makeResponse(entry.url, buildProfilesPayload(entry.actors), 200));
    }
  };

  globalThis.fetch = async (input) => {
    const url = typeof input === 'string' ? input : input.url;
    const parsed = new URL(url);
    if (
      parsed.origin !== 'https://public.api.bsky.app' ||
      parsed.pathname !== '/xrpc/app.bsky.actor.getProfiles'
    ) {
      throw new Error(`unexpected profile fetch url: ${url}`);
    }

    const actors = parsed.searchParams.getAll('actors');
    const index = runState.totalRequests;
    runState.totalRequests += 1;
    runState.chunkSizes.push(actors.length);
    runState.inFlight += 1;
    if (runState.inFlight > runState.maxInFlight) {
      runState.maxInFlight = runState.inFlight;
    }

    if (failChunkIndex >= 0) {
      // Failed-chunk scenario: keep chunks briefly in flight so concurrency is exercised,
      // then fail the designated chunk while sibling chunks return 200.
      const delayMs = index === failChunkIndex ? 15 : 5;
      return await new Promise((resolve) => {
        schedule(() => {
          releaseDeferred({ index, url, actors, resolve });
        }, delayMs);
      });
    }

    // Success scenario (5 chunks):
    // Wave 1 (chunks 0, 1, 2) waits until all 3 are simultaneously in flight,
    // pauses briefly to verify no 4th chunk starts early, then resolves in reverse
    // order (2 -> 1 -> 0). Wave 2 (chunks 3, 4) resolves in reverse order (4 -> 3).
    return await new Promise((resolve) => {
      const entry = { index, url, actors, resolve };
      if (index < 3) {
        runState.wave1.push(entry);
        if (runState.wave1.length === 3) {
          schedule(() => {
            const [c0, c1, c2] = runState.wave1;
            releaseDeferred(c2);
            schedule(() => {
              releaseDeferred(c1);
              schedule(() => {
                releaseDeferred(c0);
              }, 5);
            }, 5);
          }, 15);
        }
      } else {
        runState.wave2.push(entry);
        if (runState.wave2.length === 2) {
          schedule(() => {
            const [c3, c4] = runState.wave2;
            releaseDeferred(c4);
            schedule(() => {
              releaseDeferred(c3);
            }, 5);
          }, 10);
        }
      }
    });
  };
}

export function readProfileFetchStats() {
  return {
    totalRequests: state.totalRequests,
    maxInFlight: state.maxInFlight,
    chunkSizes: state.chunkSizes,
    completionOrder: state.completionOrder,
  };
}

export function restoreProfileFetchMock() {
  if (state) {
    state.restored = true;
    for (const id of state.timers) {
      clearTimeout(id);
    }
    state.timers = [];
  }
  if (originalFetch !== undefined) {
    globalThis.fetch = originalFetch;
    originalFetch = undefined;
  }
}
"#)]
extern "C" {
    fn installProfileFetchMock(fail_chunk_index: i32, fail_status: u16);
    fn readProfileFetchStats() -> JsValue;
    fn restoreProfileFetchMock();
}

struct RestoreFetch;

impl Drop for RestoreFetch {
    fn drop(&mut self) {
        restoreProfileFetchMock();
    }
}

fn actor_dids(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| format!("did:plc:actor-{i:03}"))
        .collect()
}

fn to_js_array(dids: &[String]) -> Array {
    let arr = Array::new();
    for did in dids {
        arr.push(&JsValue::from_str(did));
    }
    arr
}

#[wasm_bindgen_test]
async fn get_profiles_chunks_over_25_actors_with_bounded_concurrency_and_order() {
    installProfileFetchMock(-1, 200);
    let _guard = RestoreFetch;

    let dids = actor_dids(105);
    let result = catbird_mls_get_profiles(to_js_array(&dids))
        .await
        .expect("chunked profile fetch should succeed");

    let profiles: Vec<ProfileView> =
        serde_wasm_bindgen::from_value(result).expect("profiles should deserialize");
    let stats: FetchStats =
        serde_wasm_bindgen::from_value(readProfileFetchStats()).expect("stats should deserialize");

    assert_eq!(stats.total_requests, 5);
    assert_eq!(stats.chunk_sizes, vec![25, 25, 25, 25, 5]);
    assert_eq!(
        stats.max_in_flight, 3,
        "chunk concurrency must overlap up to and never exceed 3"
    );
    assert_eq!(
        stats.completion_order,
        vec![2, 1, 0, 4, 3],
        "mock chunks must resolve out of order to prove output ordering"
    );

    assert_eq!(profiles.len(), dids.len());
    for (idx, (expected_did, profile)) in dids.iter().zip(profiles.iter()).enumerate() {
        assert_eq!(
            &profile.did, expected_did,
            "profile at index {idx} must preserve input order"
        );
        assert_eq!(
            profile.handle,
            format!(
                "{}.bsky.social",
                expected_did.trim_start_matches("did:plc:")
            )
        );
        assert_eq!(
            profile.display_name.as_deref(),
            Some(format!("Display {expected_did}").as_str())
        );
        assert_eq!(
            profile.avatar.as_deref(),
            Some(format!("https://cdn.bsky.app/avatar/{expected_did}.jpg").as_str())
        );
    }
}

#[wasm_bindgen_test]
async fn get_profiles_fails_when_a_chunk_fails() {
    installProfileFetchMock(1, 503);
    let _guard = RestoreFetch;

    let dids = actor_dids(80);
    let err = catbird_mls_get_profiles(to_js_array(&dids))
        .await
        .expect_err("a failing chunk must fail catbird_mls_get_profiles");

    let message = catbird_mls_web::wasm_error::js_error_diagnostic(&err);
    assert!(
        message.contains("Profile fetch failed: 503"),
        "expected HTTP 503 failure message, got: {message}"
    );

    let stats: FetchStats =
        serde_wasm_bindgen::from_value(readProfileFetchStats()).expect("stats should deserialize");
    assert!(
        stats.max_in_flight <= 3,
        "bounded concurrency must hold even when a chunk fails (got {})",
        stats.max_in_flight
    );
    assert!(
        stats.total_requests >= 2,
        "failing chunk 1 must have been requested"
    );
}

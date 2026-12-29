#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

# With CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER naming a `wasm-bindgen-test-runner` of the
# locked wasm-bindgen version (and GECKODRIVER set), Cargo runs the tests directly, as CI does.
# That also takes Cargo's filters. A panic poisons the later tests of its page, so rerun the
# first failure alone:
#   ./test-wasm.sh --test leaf_recovery -- --exact the_test_name
if [[ -n "${CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER:-}" ]]; then
    run=(cargo test --locked --target wasm32-unknown-unknown --features test-support)
else
    run=(wasm-pack test --headless --firefox --features test-support)
fi

echo "Running browser WASM tests..."
# One page load runs a whole test binary; OPFS-backed multi-client fixtures outlast the
# runner's 20 s default.
# `wasm-bindgen-test-runner` ignores `NO_PROXY` when `HTTP_PROXY`/`HTTPS_PROXY`
# is set in the caller environment, causing local geckodriver (`127.0.0.1`)
# session creation to fail with HTTP 400. Bypass ambient proxy env for the
# local browser harness while also advertising loopback exclusions.
# Unoptimized builds overflow the linker's default 1 MiB stack in the larger client tests, which
# shows up as "index out of bounds" and a hang, so give the test binaries 8 MiB.
export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-zstack-size=8388608"
env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u all_proxy -u ALL_PROXY \
    NO_PROXY="127.0.0.1,localhost,::1" \
    no_proxy="127.0.0.1,localhost,::1" \
    AR_wasm32_unknown_unknown="$PWD/build-tools/wasm-ar" \
    WASM_BINDGEN_TEST_TIMEOUT="${WASM_BINDGEN_TEST_TIMEOUT:-900}" \
    "${run[@]}" "$@"

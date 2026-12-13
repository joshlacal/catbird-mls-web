#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "Running browser WASM tests..."
# One page load runs a whole test binary; OPFS-backed multi-client fixtures outlast the
# runner's 20 s default.
# Ensure local WebDriver (geckodriver on 127.0.0.1) is never routed through
# an external HTTP(S) proxy configured in the caller's environment.
env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u all_proxy -u ALL_PROXY \
    NO_PROXY="127.0.0.1,localhost" \
    AR_wasm32_unknown_unknown="$PWD/build-tools/wasm-ar" \
    WASM_BINDGEN_TEST_TIMEOUT="${WASM_BINDGEN_TEST_TIMEOUT:-120}" \
    wasm-pack test --headless --firefox "$@"

#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

OUT_DIR="pkg"
CONFORMANCE=0
MODE="release"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --conformance)
            OUT_DIR="pkg-conformance"
            CONFORMANCE=1
            MODE="release + golden-conformance"
            shift
            ;;
        -h|--help)
            echo "Usage: ./build.sh [--conformance]"
            echo "  (default)       Build production WASM package into pkg/"
            echo "  --conformance   Build T7-GOLDEN-50 conformance package into pkg-conformance/"
            exit 0
            ;;
        *)
            echo "Unknown option: $1 (expected --conformance)" >&2
            exit 1
            ;;
    esac
done

WASM_PACK_ARGS=(build --target web --release --out-dir "$OUT_DIR")
if [[ "$CONFORMANCE" -eq 1 ]]; then
    WASM_PACK_ARGS+=(-- --features golden-conformance)
fi

echo "Building catbird-mls-web (${MODE})..."
AR_wasm32_unknown_unknown="$PWD/build-tools/wasm-ar" \
    wasm-pack "${WASM_PACK_ARGS[@]}"

if command -v wasm-opt &>/dev/null; then
    echo "Running wasm-opt..."
    wasm-opt -Oz "${OUT_DIR}/catbird_mls_web_bg.wasm" -o "${OUT_DIR}/catbird_mls_web_bg.wasm"
fi

echo "Done. Output in ${OUT_DIR}/"

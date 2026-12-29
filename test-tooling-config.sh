#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

# Cargo config is intentionally free of a Unix shell archiver override. This
# keeps native Windows Cargo builds on Cargo's platform default; Unix WASM
# entry points inject build-tools/wasm-ar only for their own invocation.
if [[ -f .cargo/config.toml ]] && rg -n 'wasm-ar|AR_wasm32_unknown_unknown' .cargo/config.toml; then
    echo "WASM archiver must not be configured unconditionally in .cargo/config.toml" >&2
    exit 1
fi

# Verify build.sh argument assembly for both production and conformance modes
# using stub wasm-pack and wasm-opt executables (safe under Bash 3.2 + set -u).
FIXTURE_DIR="$(mktemp -d)"
trap 'rm -rf "$FIXTURE_DIR"' EXIT
STUB_BIN="$FIXTURE_DIR/bin"
LOG_FILE="$FIXTURE_DIR/invocations.log"
mkdir -p "$STUB_BIN"

cat >"$STUB_BIN/wasm-pack" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'wasm-pack\tAR=%s' "${AR_wasm32_unknown_unknown:-}" >> "$BUILD_SH_FIXTURE_LOG"
for arg in "$@"; do
    printf '\t%s' "$arg" >> "$BUILD_SH_FIXTURE_LOG"
done
printf '\n' >> "$BUILD_SH_FIXTURE_LOG"
STUB
chmod +x "$STUB_BIN/wasm-pack"

cat >"$STUB_BIN/wasm-opt" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf 'wasm-opt' >> "$BUILD_SH_FIXTURE_LOG"
for arg in "$@"; do
    printf '\t%s' "$arg" >> "$BUILD_SH_FIXTURE_LOG"
done
printf '\n' >> "$BUILD_SH_FIXTURE_LOG"
STUB
chmod +x "$STUB_BIN/wasm-opt"

: >"$LOG_FILE"
BUILD_SH_FIXTURE_LOG="$LOG_FILE" PATH="$STUB_BIN:$PATH" ./build.sh >/dev/null
expected_prod="$(printf 'wasm-pack\tAR=%s\tbuild\t--target\tweb\t--release\t--out-dir\tpkg\nwasm-opt\t-Oz\tpkg/catbird_mls_web_bg.wasm\t-o\tpkg/catbird_mls_web_bg.wasm' "$PWD/build-tools/wasm-ar")"
actual_prod="$(cat "$LOG_FILE")"
if [[ "$actual_prod" != "$expected_prod" ]]; then
    echo "FAIL: ./build.sh production invocation mismatch" >&2
    echo "Expected:" >&2
    printf '%s\n' "$expected_prod" >&2
    echo "Actual:" >&2
    printf '%s\n' "$actual_prod" >&2
    exit 1
fi

: >"$LOG_FILE"
BUILD_SH_FIXTURE_LOG="$LOG_FILE" PATH="$STUB_BIN:$PATH" ./build.sh --conformance >/dev/null
expected_conformance="$(printf 'wasm-pack\tAR=%s\tbuild\t--target\tweb\t--release\t--out-dir\tpkg-conformance\t--\t--features\tgolden-conformance\nwasm-opt\t-Oz\tpkg-conformance/catbird_mls_web_bg.wasm\t-o\tpkg-conformance/catbird_mls_web_bg.wasm' "$PWD/build-tools/wasm-ar")"
actual_conformance="$(cat "$LOG_FILE")"
if [[ "$actual_conformance" != "$expected_conformance" ]]; then
    echo "FAIL: ./build.sh --conformance invocation mismatch" >&2
    echo "Expected:" >&2
    printf '%s\n' "$expected_conformance" >&2
    echo "Actual:" >&2
    printf '%s\n' "$actual_conformance" >&2
    exit 1
fi

echo "Tooling config and build.sh argument fixture checks passed."

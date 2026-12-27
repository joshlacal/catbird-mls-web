#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [[ "${1:-}" != "--skip-build" ]]; then
    ./build.sh
fi

if [[ ! -f pkg/catbird_mls_web.d.ts ]]; then
    echo "error: pkg/catbird_mls_web.d.ts is missing; run ./build.sh first" >&2
    exit 1
fi

echo "Checking TypeScript bridge against pkg/catbird_mls_web.d.ts..."
if command -v tsc &>/dev/null; then
    tsc --noEmit
else
    npx --yes --package=typescript@5.8.3 tsc --noEmit
fi

echo "Running Node bridge unit tests..."
node --test tests/bridge-mime.mjs tests/bridge-loader.mjs

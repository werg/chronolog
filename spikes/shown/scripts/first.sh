#!/usr/bin/env bash
# Everything that needs the WebAssembly module, in one turn of heavy.sh, the most wanted number first; then the same natively.
# Usage: first.sh <jobs as JSON>. PLAYWRIGHT: its module. SHOWN_POSTGRES: the `postgres` module. SHOWN_PG: a superuser's URL.
set -uo pipefail
cd "$(dirname "$0")/.."
failed=0
RUSTFLAGS="-C target-feature=+simd128" cargo build --release --lib --target wasm32-wasip1 --features wasm-simd 2>&1 | tail -3 || exit 1
export SHOWN_WASM=$PWD/target/wasm32-wasip1/release/shown.wasm SHOWN_PLAYWRIGHT=$PLAYWRIGHT
echo "== in a tab"; node scripts/browser.mjs "$PLAYWRIGHT" "$SHOWN_WASM" "$1" || failed=1
echo "== a role from Home"; ./scripts/role.sh || failed=1
echo "== a bad page"; ./scripts/frame.sh || failed=1
echo "== native"; ./scripts/native.sh || failed=1
exit $failed

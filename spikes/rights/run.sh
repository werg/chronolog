#!/usr/bin/env bash
# run.sh <test files...>: builds the module, runs these tests with today's judge shown to it, and sums up. There (gcp.sh, dgx.sh) and not here.
set -eu; cd "$(dirname "$0")/../.."; export RIGHTS_OUT=$PWD/spikes/rights/out PATH=$HOME/.cargo/bin:$PATH; rm -rf "$RIGHTS_OUT"
# The stack of the module that ships (tools/build-rights-wasm.ts)
(cd rust/core && RUSTFLAGS="-C link-arg=-zstack-size=65536" cargo build -q --release --target wasm32-unknown-unknown -p chronolog-rights)
export RIGHTS_WASM=$PWD/rust/core/target/wasm32-unknown-unknown/release/chronolog_rights.wasm
node_modules/.bin/vitest run --config spikes/rights/vitest.config.ts "$@" >"$RIGHTS_OUT.log" 2>&1 || true; grep "Error:" "$RIGHTS_OUT.log" | sort | uniq -c | head -5; grep -v "^$" "$RIGHTS_OUT.log" | tail -${TAIL:-40}
node spikes/rights/sum.ts "$RIGHTS_OUT" ${SUM:-60} ${DETAIL:-}

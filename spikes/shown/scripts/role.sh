#!/usr/bin/env bash
# The role from Home, end to end. Run through heavy.sh. Needs SHOWN_PG (a superuser's URL) and SHOWN_POSTGRES (the `postgres` module).
set -euo pipefail
cd "$(dirname "$0")/.."
export SHOWN_PG=${SHOWN_PG:-postgres://namlu:namlu@127.0.0.1:5437/namlu}
export SHOWN_POSTGRES=${SHOWN_POSTGRES:-/home/werg/namlu/node_modules/.pnpm/postgres@3.4.9/node_modules/postgres/src/index.js}
export SHOWN_WASM=$PWD/target/wasm32-wasip1/release/shown.wasm
node --no-warnings --experimental-transform-types --import ./home/ts.mjs --test --test-concurrency=1 --test-reporter=spec home/seat.test.mjs home/role.test.mjs

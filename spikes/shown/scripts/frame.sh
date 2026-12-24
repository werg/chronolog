#!/usr/bin/env bash
# The key frame in two browsers. Run through heavy.sh. Needs SHOWN_PLAYWRIGHT.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=$PWD/node_modules/.cache/frame.js
../../node_modules/.bin/esbuild frame/frame.mjs --bundle --format=esm --outfile="$OUT" --log-level=warning
SHOWN_FRAME=$OUT node --test --test-reporter=spec frame/frame.test.mjs

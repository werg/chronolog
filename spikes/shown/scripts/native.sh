#!/usr/bin/env bash
# The same machine without a browser, and the bits of security. Then the same with other parameters, to see what they would bring.
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(uname -m)" = x86_64 ] && export RUSTFLAGS="-C target-cpu=x86-64-v3"
cargo build --release 2>&1 | tail -3
B=target/release/shown
uptime
for c in "seat 8" "seat 12" "seat 20" "message 10" "total 12" "total 20"; do $B sec $c private; $B bench $c private 15; done
echo "== other parameters: log blowup, places opened, bits of work"
for p in "3 60 16" "4 47 16"; do for c in "seat 8" "seat 20"; do $B sec $c private 1 $p; $B bench $c private 9 $p; done; done
$B bulk

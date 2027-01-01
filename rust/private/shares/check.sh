#!/usr/bin/env bash
# check.sh: all that is checked about this crate but the laws (prove.sh) and the model of the dealing (pnpm verify:crypto)
set -euo pipefail
export PATH=$HOME/.cargo/bin:$PATH
cd "$(dirname "$(readlink -f "$0")")"
python3 ref/shares.py
cargo clippy --all-features --all-targets -- -D warnings
cargo clippy -- -D warnings
cargo test --all-features
cargo test --all-features --release
cargo build --release --all-features --target wasm32-unknown-unknown

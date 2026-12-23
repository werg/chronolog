#!/bin/sh
# words.wasm from guests/self-image/example, with Rust 1.94.1. Cargo mixes the folder into the names of functions, and with
# them into their order, so it is always built in the same one: every checkout gives the same bytes.
set -eu
cd "$(dirname "$0")"
to=$PWD/words.wasm dir=/tmp/chronolog-self-image-build
mkdir "$dir" # fails if another build is at it
trap 'rm -r /tmp/chronolog-self-image-build' EXIT
(cd ../../../../../guests/self-image && cp -r Cargo.toml src example "$dir/")
cd "$dir/example"
CARGO_TARGET_DIR=$dir/target RUSTFLAGS="--remap-path-prefix=$HOME=/home" cargo +1.94.1 build --release --locked --target wasm32-wasip1
cp "$dir/target/wasm32-wasip1/release/words.wasm" "$to"

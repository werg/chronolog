#!/bin/bash
# Builds seal.wasm, translate.wasm, system.wasm and slices.wasm, which both prover and verifier take in: a verifier with other bytes accepts none of the proofs. All of its memory is there from the start, and what isn't used costs nothing.
# The stack has 1 MiB for a run and 256 KiB for each of the 64 jobs that `chronolog_proc.spawn` may run inside one another, each of which is a call within the system. That is an estimate: a thread of 2 MiB is too little for them
# in the reference built for this machine, and its frames are larger than those of 32 bits. What is too little ends the run without a proof, since the stack lies first in memory and can't grow into anything.
# --check: whether the modules that lie here are what their sources give. They are the same wherever they are built.
set -eu; cd "$(dirname "$0")"; root=$(git rev-parse --show-toplevel); cargo=${CARGO_HOME:-$HOME/.cargo}
toolchain=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$root/rust-toolchain.toml")
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$root=/chronolog"$'\x1f'"--remap-path-prefix=$cargo=/cargo"$'\x1f'"-Clink-arg=--initial-memory=536870912"$'\x1f'"-Clink-arg=--max-memory=536870912"$'\x1f'"-Clink-arg=-zstack-size=17825792"$'\x1f'"-Clink-arg=--export=__heap_base"
export RUSTC_WRAPPER=$PWD/rustc.sh
# Cargo doesn't build again what an earlier rustc.sh has built, so each has a folder of its own.
export CARGO_TARGET_DIR=$PWD/target/$(sha256sum rustc.sh | cut -c1-12)
build() { "$cargo/bin/cargo" "+$toolchain" build --release --target wasm32-unknown-unknown "$@"; }
build; made=$CARGO_TARGET_DIR/wasm32-unknown-unknown/release
# The same system for one slice of a job
cp $made/system.wasm $CARGO_TARGET_DIR/whole.wasm; build -p chronolog-wasm-native-system --features chronolog-wasm-native-system/slices; mv $made/system.wasm $made/slices.wasm; mv $CARGO_TARGET_DIR/whole.wasm $made/system.wasm
for f in seal translate system slices; do
  if [ "${1:-}" = --check ]; then cmp $made/$f.wasm ../$f.wasm || { echo "$f.wasm isn't what its sources give: run seal/build.sh" >&2; exit 1; }
  else cp $made/$f.wasm ..; ls -l ../$f.wasm; fi
done

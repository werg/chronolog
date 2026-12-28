#!/usr/bin/env bash
# Build the modules (all in out/): `fast` is what is measured, `small` is for its size. Run on a build machine (gcp.sh or dgx.sh), from this folder.
set -e; cd "$(dirname "$0")"; mkdir -p out
export CARGO_TARGET_DIR=$PWD/target
for p in release small; do
  cargo build -q --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown --profile $p
  for m in root door work; do cp target/wasm32-unknown-unknown/$p/$m.wasm out/$m.$p.wasm; done
done
ls -l out/*.wasm | awk '{print $5, $9}'

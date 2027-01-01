#!/usr/bin/env bash
# Every check of rust/secret (docs/SECRET_PROGRAMS.md §7). `check.sh aeneas` tries only whether Charon and Aeneas take the interpreter; that is no proof of it.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
export PATH=$HOME/.cargo/bin:$HOME/.elan/bin:$PATH
if [ "${1:-}" = aeneas ]; then
  : "${AENEAS:?the folder of charon and aeneas}"
  out=$PWD/target/aeneas; rm -rf "$out"; mkdir -p "$out"; cp -r wires/src "$out/"
  printf '[package]\nname = "chronolog-wires"\nversion = "0.1.0"\nedition = "2021"\n[workspace]\n' > "$out/Cargo.toml"
  cd "$out"
  CARGO_TARGET_DIR=$out/target PATH=$AENEAS:$PATH charon cargo --preset=aeneas -- --target wasm32-unknown-unknown
  "$AENEAS/aeneas" -backend lean ./*.llbc -dest .
  ! grep -lE 'sorry|^axiom' ./*.lean || { echo "not all of it was translated"; exit 1; }
  exit
fi
locked=(); [ ! -f Cargo.lock ] || locked=(--locked)
cargo build "${locked[@]}" --release -p chronolog-secret-programs --target wasm32-unknown-unknown
cargo test "${locked[@]}" --workspace
# Ours alone: the frontend is checked in its own folder
cargo clippy "${locked[@]}" --no-deps --workspace --exclude chronolog-secret-programs --all-targets -- -D warnings
# The compiler as it runs in a derivation
cargo build "${locked[@]}" --release -p chronolog-secret-compiler --target wasm32-wasip1
said=$(lean proof/SecretPrograms.lean 2>&1) || { echo "$said"; exit 1; }
echo "$said"
if grep 'depends on axioms' <<< "$said" | sed 's/.*\[//; s/\]//; s/propext\|Classical.choice\|Quot.sound\|,\| //g' | grep -q .; then echo "an axiom of its own"; exit 1; fi
if grep -qE "warning|sorry" <<< "$said"; then echo "the proof has a hole"; exit 1; fi

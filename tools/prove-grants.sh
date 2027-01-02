#!/usr/bin/env bash
# Proves the laws of `rust/core/grants`, the conditions on which rights rest (docs/POWERS.md §12.1).
#
# A proof is about the Rust itself: Charon and Aeneas turn the crate into Lean, and that is what the theorems of `rust/core/grants/proof` speak of. For this
#   AENEAS        is a folder with the programs `charon` and `aeneas`
#   AENEAS_LEAN   is its Lean library, built, with the packages that needs (backends/lean)
# Lean's hints on style are off. A hole, a function left out, an axiom beyond Lean's three, a warning or an error makes it fail. So does a missing tool.
set -euo pipefail
: "${AENEAS:?the folder of charon and aeneas}" "${AENEAS_LEAN:?their Lean library}"
root=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
at=$root/rust/core/grants
dir=$root/rust/core/target/proofs/grants
export PATH=$HOME/.cargo/bin:$PATH
rm -rf "$dir"
mkdir -p "$dir"
cp -rL "$at/src" "$at"/proof/*.lean "$dir/"
# On its own, without the workspace it belongs to
printf '[package]\nname = "grants"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n[workspace]\n' > "$dir/Cargo.toml"
cd "$dir"
{ CARGO_TARGET_DIR=$dir/target PATH=$AENEAS:$PATH charon cargo --preset=aeneas -- --target wasm32-unknown-unknown && "$AENEAS/aeneas" -backend lean ./*.llbc -dest .; } > translate.out 2>&1 || { tail -n 30 translate.out; exit 1; }
if grep -qi 'could not translate' translate.out || grep -qE 'sorry|^axiom' Grants.lean; then echo 'grants: not all of it was translated'; exit 1; fi
lib=$AENEAS_LEAN/.lake
lean=$(ls -d "$HOME"/.elan/toolchains/*"$(sed 's/.*://' "$AENEAS_LEAN/lean-toolchain")")/bin/lean
export LEAN_PATH
LEAN_PATH=$dir:$lib/build/lib/lean$(printf ':%s' "$lib"/packages/*/.lake/build/lib/lean)
"$lean" -M 6000 -o Grants.olean Grants.lean > made.out 2>&1 || { cat made.out; exit 1; }
for f in "$at"/proof/*.lean; do
  f=$(basename "$f" .lean)
  "$lean" -M 6000 -Dweak.linter.all=false -o "$f.olean" "$f.lean" > "$f.out" 2>&1 || { cat "$f.out"; exit 1; }
  if grep -qE 'warning|sorry' "$f.out"; then cat "$f.out"; exit 1; fi
  if grep 'depends on axioms' "$f.out" | sed 's/.*\[//; s/\]//; s/propext\|Classical.choice\|Quot.sound\|,\| //g' | grep -q .; then echo "$f: an axiom of its own"; exit 1; fi
done
n=$(cat -- *.out | grep -c 'depends on axioms\|does not depend' || true)
[ "$n" -gt 0 ] || { echo 'grants: names no theorem'; exit 1; }
echo "grants: $n theorems"

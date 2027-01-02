#!/usr/bin/env bash
# prove.sh: proves the laws in proof/ about src/steps.rs itself, as prove.sh of the shares does for theirs, and on top of those.
#   AENEAS        the folder with `charon` and `aeneas`
#   AENEAS_LEAN   its Lean library, built
# `prove.sh math` checks only what doesn't speak of the Rust (the two variables too).
#
# steps.rs is put into a copy of the crate `chronolog_shares`, so that one translation has both, and SharesProof.lean holds for it word for word.
set -euo pipefail
: "${AENEAS:?the folder of charon and aeneas}" "${AENEAS_LEAN:?their Lean library}"
at=$(cd "$(dirname "$(readlink -f "$0")")" && pwd); shares=$at/../shares; dir=$at/target/proof
export PATH=$HOME/.cargo/bin:$PATH
rm -rf "$dir"; mkdir -p "$dir"; cp -r "$shares/src" "$shares/Cargo.toml" "$shares"/proof/*.lean "$at"/proof/*.lean "$dir/"
cp "$at/src/steps.rs" "$dir/src/"; echo 'pub mod steps;' >> "$dir/src/lib.rs"; echo '[workspace]' >> "$dir/Cargo.toml"
cd "$dir"
lib=$AENEAS_LEAN/.lake; lean=$(ls -d "$HOME"/.elan/toolchains/*"$(sed 's/.*://' "$AENEAS_LEAN/lean-toolchain")")/bin/lean
LEAN_PATH=$dir:$lib/build/lib/lean$(printf ':%s' "$lib"/packages/*/.lake/build/lib/lean); export LEAN_PATH
theorems=0
prove() { # prove NAME: a hole, a warning or an axiom beyond Lean's three makes it fail
  "$lean" -M 8000 -Dweak.linter.all=false -o "$1.olean" "$1.lean" > "$1.out" 2>&1 || { cat "$1.out"; exit 1; }
  if grep -qE 'warning|sorry' "$1.out"; then cat "$1.out"; exit 1; fi
  if tr '\n' ' ' < "$1.out" | grep -o 'depends on axioms: \[[^]]*\]' | sed 's/.*\[//; s/\]//; s/propext\|Classical.choice\|Quot.sound\|,\| //g' | grep -q .; then echo "$1: an axiom of its own"; cat "$1.out"; exit 1; fi
  local n; n=$(grep -c 'depends on axioms\|does not depend' "$1.out" || true); [ "$n" -gt 0 ] || { echo "$1 names no theorem"; exit 1; }
  theorems=$((theorems + n))
}
prove GaloisRing
prove Sharing
prove EngineMath
if [ "${1:-}" = math ]; then echo "engine, without the Rust: $theorems theorems, those of the shares among them"; exit; fi
{ CARGO_TARGET_DIR=$dir/target PATH=$AENEAS:$PATH charon cargo --preset=aeneas -- --target wasm32-unknown-unknown && "$AENEAS/aeneas" -backend lean ./*.llbc -dest .; } > translate.out 2>&1 ||
  { tail -n 20 translate.out; exit 1; }
if grep -qi 'could not translate' translate.out || grep -qE 'sorry|^axiom' ChronologShares.lean; then echo "not all of it was translated"; exit 1; fi
"$lean" -M 8000 -o ChronologShares.olean ChronologShares.lean > made.out 2>&1 || { cat made.out; exit 1; }
prove SharesProof
prove EngineProof
echo "engine: $theorems theorems, those of the shares among them"

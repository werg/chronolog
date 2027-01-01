#!/usr/bin/env bash
# prove.sh: proves the laws in proof/ about src itself (without features), as the ledger's `scripts/contracts.sh prove` does for its bases. It goes when Chronolog has
# that as a tool (docs/PRIVATE_COMPUTE_PHASE2-4.md §7, Z1). `prove.sh math` checks only the files that don't speak of the Rust.
#   AENEAS        the folder with `charon` and `aeneas`
#   AENEAS_LEAN   its Lean library, built
set -euo pipefail
: "${AENEAS:?the folder of charon and aeneas}" "${AENEAS_LEAN:?their Lean library}"
at=$(cd "$(dirname "$(readlink -f "$0")")" && pwd); dir=$at/target/proof
export PATH=$HOME/.cargo/bin:$PATH
rm -rf "$dir"; mkdir -p "$dir"; cp -r "$at/src" "$at/Cargo.toml" "$at"/proof/*.lean "$dir/"; echo '[workspace]' >> "$dir/Cargo.toml"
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
if [ "${1:-}" = math ]; then echo "shares, without the Rust: $theorems theorems"; exit; fi
{ CARGO_TARGET_DIR=$dir/target PATH=$AENEAS:$PATH charon cargo --preset=aeneas -- --target wasm32-unknown-unknown && "$AENEAS/aeneas" -backend lean ./*.llbc -dest .; } > translate.out 2>&1 ||
  { tail -n 20 translate.out; exit 1; }
if grep -qi 'could not translate' translate.out || grep -qE 'sorry|^axiom' ChronologShares.lean; then echo "not all of it was translated"; exit 1; fi
"$lean" -M 8000 -o ChronologShares.olean ChronologShares.lean > made.out 2>&1 || { cat made.out; exit 1; }
prove SharesProof
echo "shares: $theorems theorems"

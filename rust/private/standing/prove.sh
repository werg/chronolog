#!/usr/bin/env bash
# prove.sh: proves the laws in proof/ about src/lib.rs itself, as the ledger's `scripts/contracts.sh prove` does for its bases. It goes when Chronolog has that
# as a tool (docs/PRIVATE_COMPUTE_PHASE2-4.md §7, Z1).
#   AENEAS        the folder with `charon` and `aeneas`
#   AENEAS_LEAN   its Lean library, built
set -euo pipefail
: "${AENEAS:?the folder of charon and aeneas}" "${AENEAS_LEAN:?their Lean library}"
at=$(cd "$(dirname "$(readlink -f "$0")")" && pwd); dir=$at/target/proof
export PATH=$HOME/.cargo/bin:$PATH
rm -rf "$dir"; mkdir -p "$dir"; cp -r "$at/src" "$at/Cargo.toml" "$at"/proof/*.lean "$dir/"; echo '[workspace]' >> "$dir/Cargo.toml"
cd "$dir"
{ CARGO_TARGET_DIR=$dir/target PATH=$AENEAS:$PATH charon cargo --preset=aeneas -- --target wasm32-unknown-unknown && "$AENEAS/aeneas" -backend lean ./*.llbc -dest .; } > translate.out 2>&1 ||
  { tail -n 20 translate.out; exit 1; }
if grep -qi 'could not translate' translate.out || grep -qE 'sorry|^axiom' Standing.lean; then echo "not all of it was translated"; exit 1; fi
lib=$AENEAS_LEAN/.lake; lean=$(ls -d "$HOME"/.elan/toolchains/*"$(sed 's/.*://' "$AENEAS_LEAN/lean-toolchain")")/bin/lean
LEAN_PATH=$dir:$lib/build/lib/lean$(printf ':%s' "$lib"/packages/*/.lake/build/lib/lean); export LEAN_PATH
"$lean" -M 6000 -o Standing.olean Standing.lean > made.out 2>&1 || { cat made.out; exit 1; }
"$lean" -M 6000 -Dweak.linter.all=false -o StandingProof.olean StandingProof.lean > StandingProof.out 2>&1 || { cat StandingProof.out; exit 1; }
if grep -qE 'warning|sorry' StandingProof.out; then cat StandingProof.out; exit 1; fi
if grep 'depends on axioms' StandingProof.out | sed 's/.*\[//; s/\]//; s/propext\|Classical.choice\|Quot.sound\|,\| //g' | grep -q .; then echo "an axiom of its own"; exit 1; fi
n=$(grep -c 'depends on axioms\|does not depend' StandingProof.out || true); [ "$n" -gt 0 ] || { echo "it names no theorem"; exit 1; }
echo "standing: $n theorems"

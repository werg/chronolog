#!/usr/bin/env bash
# prove.sh: proves the laws in proof/ about src/lib.rs itself (without features), as `rust/private/standing/prove.sh` does for its crate. It goes when Chronolog has that as a tool
# (docs/PRIVATE_COMPUTE_PHASE2-4.md §7, Z1).
#   AENEAS        the folder with `charon` and `aeneas`
#   AENEAS_LEAN   its Lean library, built
set -euo pipefail
: "${AENEAS:?the folder of charon and aeneas}" "${AENEAS_LEAN:?their Lean library}"
at=$(cd "$(dirname "$(readlink -f "$0")")" && pwd); dir=$at/target/proof
export PATH=$HOME/.cargo/bin:$PATH
rm -rf "$dir"; mkdir -p "$dir/src"; cp "$at/src/lib.rs" "$dir/src/"; cp "$at"/proof/*.lean "$dir/"
# lib.rs needs no other crate, so it is translated by itself
printf '[package]\nname = "outcome"\nversion = "0.1.0"\nedition = "2021"\n[features]\nstandard = []\nprepared = []\n[workspace]\n' > "$dir/Cargo.toml"
cd "$dir"
{ CARGO_TARGET_DIR=$dir/target PATH=$AENEAS:$PATH charon cargo --preset=aeneas -- --target wasm32-unknown-unknown && "$AENEAS/aeneas" -backend lean ./*.llbc -dest .; } > translate.out 2>&1 ||
  { tail -n 20 translate.out; exit 1; }
if grep -qi 'could not translate' translate.out || grep -qE 'sorry|^axiom' Outcome.lean; then echo "not all of it was translated"; exit 1; fi
lib=$AENEAS_LEAN/.lake; lean=$(ls -d "$HOME"/.elan/toolchains/*"$(sed 's/.*://' "$AENEAS_LEAN/lean-toolchain")")/bin/lean
LEAN_PATH=$dir:$lib/build/lib/lean$(printf ':%s' "$lib"/packages/*/.lake/build/lib/lean); export LEAN_PATH
"$lean" -M 6000 -o Outcome.olean Outcome.lean > made.out 2>&1 || { cat made.out; exit 1; }
"$lean" -M 6000 -Dweak.linter.all=false -o OutcomeProof.olean OutcomeProof.lean > OutcomeProof.out 2>&1 || { cat OutcomeProof.out; exit 1; }
if grep -qE 'warning|sorry' OutcomeProof.out; then cat OutcomeProof.out; exit 1; fi
if tr '\n' ' ' < OutcomeProof.out | grep -o 'depends on axioms: \[[^]]*\]' | sed 's/.*\[//; s/\]//; s/propext\|Classical.choice\|Quot.sound\|,\| //g' | grep -q .; then echo "an axiom of its own"; cat OutcomeProof.out; exit 1; fi
n=$(grep -c 'depends on axioms\|does not depend' OutcomeProof.out || true); [ "$n" -gt 0 ] || { echo "it names no theorem"; exit 1; }
echo "outcome: $n theorems"

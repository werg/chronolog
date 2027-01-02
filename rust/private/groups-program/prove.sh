#!/usr/bin/env bash
# prove.sh: proves the laws in proof/ about src/rules.rs itself, as `rust/private/tasks-program/prove.sh` does. That file needs no other, so it is translated as a crate of its own.
#   AENEAS        the folder with `charon` and `aeneas`
#   AENEAS_LEAN   its Lean library, built
set -euo pipefail
: "${AENEAS:?the folder of charon and aeneas}" "${AENEAS_LEAN:?their Lean library}"
at=$(cd "$(dirname "$(readlink -f "$0")")" && pwd); dir=$at/target/proof
export PATH=$HOME/.cargo/bin:$PATH
rm -rf "$dir"; mkdir -p "$dir/src"; cp "$at/src/rules.rs" "$dir/src/lib.rs"; cp "$at"/proof/*.lean "$dir/"
printf '[package]\nname = "group_rules"\nversion = "0.1.0"\nedition = "2021"\n[workspace]\n' > "$dir/Cargo.toml"
cd "$dir"
{ CARGO_TARGET_DIR=$dir/target PATH=$AENEAS:$PATH charon cargo --preset=aeneas -- --target wasm32-unknown-unknown && "$AENEAS/aeneas" -backend lean ./*.llbc -dest .; } > translate.out 2>&1 ||
  { tail -n 20 translate.out; exit 1; }
if grep -qi 'could not translate' translate.out || grep -qE 'sorry|^axiom' GroupRules.lean; then echo "not all of it was translated"; exit 1; fi
lib=$AENEAS_LEAN/.lake; lean=$(ls -d "$HOME"/.elan/toolchains/*"$(sed 's/.*://' "$AENEAS_LEAN/lean-toolchain")")/bin/lean
LEAN_PATH=$dir:$lib/build/lib/lean$(printf ':%s' "$lib"/packages/*/.lake/build/lib/lean); export LEAN_PATH
"$lean" -M 6000 -o GroupRules.olean GroupRules.lean > made.out 2>&1 || { cat made.out; exit 1; }
"$lean" -M 6000 -Dweak.linter.all=false -o GroupRulesProof.olean GroupRulesProof.lean > GroupRulesProof.out 2>&1 || { cat GroupRulesProof.out; exit 1; }
if grep -qE 'warning|sorry' GroupRulesProof.out; then cat GroupRulesProof.out; exit 1; fi
if grep 'depends on axioms' GroupRulesProof.out | sed 's/.*\[//; s/\]//; s/propext\|Classical.choice\|Quot.sound\|,\| //g' | grep -q .; then echo "an axiom of its own"; exit 1; fi
n=$(grep -c 'depends on axioms\|does not depend' GroupRulesProof.out || true); [ "$n" -gt 0 ] || { echo "it names no theorem"; exit 1; }
echo "groups-program: $n theorems"

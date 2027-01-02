#!/usr/bin/env bash
# check.sh [test] [cases] [controls] [prove]: every check of this crate. Without words all but `prove`, which needs the tools that turn Rust into Lean:
#   AENEAS        a folder with the programs `charon` and `aeneas`
#   AENEAS_LEAN   its Lean library, built, with the packages that needs (backends/lean)
# test      the laws on made-up pools, and the tables of the documents
# cases     the second evaluator, specs/lean/draw/Draw.lean, answers made-up cases too
# controls  takes each rule out once. A test has to fail then
# prove     the laws in proof/ about the Rust itself. A hole, a function left out, an axiom beyond Lean's three, a warning or an error makes it fail
set -euo pipefail
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
export PATH=$HOME/.cargo/bin:$HOME/.elan/bin:$PATH
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
locked=(); [ ! -f "$here/../Cargo.lock" ] || locked=(--locked)

controls() {
  # A copy with a target of its own. The tests read the documents two folders further up
  local at=$work/rust/private/draw n=0 name from to
  mkdir -p "$at"; cp -r "$here/src" "$here/tests" "$here/Cargo.toml" "$at/"; echo '[workspace]' >> "$at/Cargo.toml"; ln -s "$here/../../../docs" "$work/docs"
  while IFS='~' read -r name from to; do
    [ -n "$name" ] || continue
    cp "$here/src/lib.rs" "$at/src/lib.rs"
    FROM=$from TO=$to perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$at/src/lib.rs"
    if cmp -s "$here/src/lib.rs" "$at/src/lib.rs"; then echo "$name: its text isn't there any more"; return 1; fi
    (cd "$at" && CARGO_TARGET_DIR=$work/target cargo test --no-run) > "$work/out" 2>&1 || { cat "$work/out"; echo "$name: doesn't compile"; return 1; }
    if (cd "$at" && CARGO_TARGET_DIR=$work/target cargo test) > "$work/out" 2>&1; then echo "$name: nothing fails without it"; return 1; fi
    n=$((n + 1))
  done <<'RULES'
one seat for a name~if alike(&o.name, &s.name) { return false }~
the limit for one provider~if alike(&o.provider, &s.provider) { same += 1 }~
its size~(k - 1) / 2~k / 2
pools in order~if !ordered(pool) { return None }~
only full groups~if sits.len() == n {~if sits.len() <= n {
nobody comes back~if is_gone(gone, &s.name) { return false }~
different people~chances = one_before(&chances, drawn, people - bad, people - drawn)~chances = one_before(&chances, drawn, people - bad, people)
rounded up~ + (all - 1)) / all~) / all
larger providers apart~if there > most {~if there > pool.len() {
new seats count~more_seats(here, replaced, there)~here
new seats count for the others too~more_seats(seats, replaced, people)~seats
the worst spread~while heaps <= units {~while heaps < units {
the other parts' share~units - heaps, need~units, need
what is still needed~less(need, i)~need
heaps rounded up~{ bad / grain + parts }~{ bad / grain }
tries add up~{ spent + now }~{ now }
RULES
  echo "$n rules, and a test fails without each"
}

prove() {
  : "${AENEAS:?the folder of charon and aeneas}" "${AENEAS_LEAN:?their Lean library}"
  local dir=$work/proof lib=$AENEAS_LEAN/.lake lean f n
  mkdir -p "$dir"; cp -r "$here/src" "$here"/proof/*.lean "$dir/"
  # Without `places`: the hash isn't what the proofs are about
  printf '[package]\nname = "draw"\nversion = "0.1.0"\nedition = "2021"\n[features]\nplaces = []\n[workspace]\n' > "$dir/Cargo.toml"
  cd "$dir"
  { CARGO_TARGET_DIR=$dir/target PATH=$AENEAS:$PATH charon cargo --preset=aeneas -- --target wasm32-unknown-unknown && "$AENEAS/aeneas" -backend lean ./*.llbc -dest .; } > translate.out 2>&1 || { tail -n 20 translate.out; return 1; }
  if grep -qi 'could not translate' translate.out || grep -qE 'sorry|^axiom' Draw.lean; then echo "not all of it was translated"; return 1; fi
  # What the proofs speak of stays to be looked at
  mkdir -p "$here/../target"; cp Draw.lean "$here/../target/Draw.lean"
  lean=$(ls -d "$HOME"/.elan/toolchains/*"$(sed 's/.*://' "$AENEAS_LEAN/lean-toolchain")")/bin/lean
  export LEAN_PATH; LEAN_PATH=$dir:$lib/build/lib/lean$(printf ':%s' "$lib"/packages/*/.lake/build/lib/lean)
  for f in Draw DrawProof RiskProof; do
    "$lean" -M 6000 -Dweak.linter.all=false -o "$f.olean" "$f.lean" > "$f.out" 2>&1 || { cat "$f.out"; return 1; }
    [ "$f" != Draw ] || continue
    if grep -qE 'warning|sorry' "$f.out"; then cat "$f.out"; return 1; fi
    if grep 'depends on axioms' "$f.out" | sed 's/.*\[//; s/\]//; s/propext\|Classical.choice\|Quot.sound\|,\| //g' | grep -q .; then echo "$f: an axiom of its own"; return 1; fi
  done
  n=$(cat DrawProof.out RiskProof.out | grep -c 'depends on axioms\|does not depend' || true)
  [ "$n" -ge 20 ] || { echo "only $n theorems are named"; return 1; }
  echo "$n theorems"
}

[ $# -gt 0 ] || set -- test cases controls
for what in "$@"; do case $what in
  test) cargo test "${locked[@]}" --manifest-path "$here/Cargo.toml" ;;
  cases)
    cargo run "${locked[@]}" --quiet --release --manifest-path "$here/Cargo.toml" --example cases > "$work/cases"
    lean --run "$here/../../../specs/lean/draw/Draw.lean" "$work/cases" ;;
  controls) controls ;;
  prove) (prove) ;;
  *) echo "check.sh: no $what"; exit 1 ;;
esac; done

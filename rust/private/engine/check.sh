#!/usr/bin/env bash
# check.sh [lint] [test] [module] [controls] [prove]: every check of this crate. Without words all but `prove`, which needs the tools that prove.sh names.
# test      both schemes against the circuit itself, and a liar at every message
# module    engine.wasm, in rust/private/target/wasm32-unknown-unknown/release/chronolog_engine.wasm. It may import nothing
# controls  takes each rule out once. The test that is named beside it has to fail then
set -euo pipefail
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
export PATH=$HOME/.cargo/bin:$PATH
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
of=(--locked --manifest-path "$here/Cargo.toml" -p chronolog_engine)

module() {
  cargo rustc "${of[@]}" --release --lib --features module --crate-type cdylib --target wasm32-unknown-unknown
  node -e '
    const m = new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))
    if (WebAssembly.Module.imports(m).length > 0) throw new Error("it imports something")
    const has = new Set(WebAssembly.Module.exports(m).map(e => e.name))
    for (const e of ["memory", "engine_room", "engine_said", "engine_said_bytes", "engine_new", "engine_step", "engine_drop", "engine_cost", "engine_deal", "engine_held", "engine_mask", "engine_open"]) if (!has.has(e)) throw new Error(`no ${e}`)
  ' "$here/../target/wasm32-unknown-unknown/release/chronolog_engine.wasm"
}

# That `v` solves the equation has no test of its own: where none does, `w` is no inverse either. The law `root_says` is what holds that condition
controls() {
  local at=$work/private n=0 name file test from to
  mkdir -p "$at/shares"; cp -r "$here/../shares/src" "$here/../shares/Cargo.toml" "$at/shares/"
  mkdir -p "$at/engine"; cp -r "$here/src" "$here/tests" "$here/Cargo.toml" "$at/engine/"; cp "$here/../Cargo.lock" "$at/"
  printf '[workspace]\nresolver = "2"\nmembers = ["shares", "engine"]\n[profile.release]\noverflow-checks = true\n' > "$at/Cargo.toml"
  # Each test passes as things are. Otherwise its failing says nothing
  (cd "$at" && cargo test --offline --release -p chronolog_engine) > "$work/out" 2>&1 || { cat "$work/out"; echo "a test fails with every rule in place"; return 1; }
  while IFS='~' read -r name file test from to; do
    [ -n "$name" ] || continue
    cp "$here/src/$file" "$at/engine/src/$file"
    FROM=$from TO=$to perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$at/engine/src/$file"
    if cmp -s "$here/src/$file" "$at/engine/src/$file"; then echo "$name: its text isn't there any more"; return 1; fi
    (cd "$at" && cargo test --offline --release -p chronolog_engine --no-run) > "$work/out" 2>&1 || { cat "$work/out"; echo "$name: doesn't compile"; return 1; }
    if (cd "$at" && cargo test --offline --release -p chronolog_engine "$test") > "$work/out" 2>&1; then echo "$name: $test passes without it"; return 1; fi
    grep -q "$test .*FAILED\|$test.*panicked" "$work/out" || { cat "$work/out"; echo "$name: it isn't $test that failed"; return 1; }
    cp "$here/src/$file" "$at/engine/src/$file"
    n=$((n + 1))
  done <<'RULES'
exactly 2t + 1 seats~seat.rs~exactly_as_many_seats~seats.len() == 2 * t as usize + 1~seats.len() > 2 * t as usize
one answer for everything~three.rs~a_stop_says_one_thing~if w.iter().all(|w| *w == 0) && b.iter()~if !w.iter().all(|w| *w == 0) { return Err(Stop::Over); } if b.iter()
random bits are checked before they are used~drawn.rs~bits_are_checked_before_they_are_used~check::<Self>(self, claims, Claims::new()).await?;~
the check~run.rs~three_seats_find_every_lie~if level.check {~if false {
the check, for drawn seats~run.rs~drawn_seats_find_every_lie~if level.check {~if false {
opened words are checked~drawn.rs~drawn_seats_find_every_lie~got.zero_words.push((open.claim, up.bits));~
opened bits are checked~drawn.rs~drawn_seats_find_every_lie~got.zero_lanes.push((open.claim, up.bits));~
opened inputs are checked~drawn.rs~drawn_seats_find_every_lie~zero_words: said.iter().zip(&words).map(|(open, up)| (open.claim, up.bits))~zero_words: said.iter().zip(&words).map(|(open, up)| (ring::sub(&open.claim, &open.claim), up.bits))
opened input bits are checked~drawn.rs~drawn_seats_find_a_lie_that_leaves_a_bit~zero_lanes: said_lanes.iter().zip(&lanes).map(|(open, up)| (open.claim, up.bits))~zero_lanes: said_lanes.iter().zip(&lanes).map(|(open, up)| (ring::sub(&open.claim, &open.claim), up.bits))
both other seats say the same~steps.rs~three_seats_find_every_lie~from_next.same(from_before)~from_next.same(from_next)
all saw the same~line.rs~seats_that_saw_different_numbers_stop~good &= r.take(32)? == mine;~r.take(32)?;
only a root comes out~steps.rs~random_bits_are_bits~sure(q, r)~Some(r)
only what counts is sent~line.rs~only_what_counts_leaves~(w.raw() & low(bits))~w.raw()
outputs are cut~run.rs~outputs_are_cut~S::cut(&words[*i as usize], *k)~words[*i as usize]
masked outputs are cut~seat.rs~what_drawn_seats_show_is_cut~c1: sum.c1 & low(k)~c1: sum.c1
a seed for words and one for bits~dealt.rs~words_and_bits_have_seeds_of_their_own~[seed(0), seed(4)]~[seed(0), seed(0)]
RULES
  echo "$n rules, and a test fails without each"
}

[ $# -gt 0 ] || set -- lint test module controls
for what in "$@"; do case $what in
  lint) cargo clippy "${of[@]}" --all-targets -- -D warnings; cargo clippy "${of[@]}" --features module -- -D warnings ;;
  test) cargo test "${of[@]}" --release ;;
  module) module ;;
  controls) controls ;;
  prove) "$here/prove.sh" ;;
  *) echo "check.sh: no $what"; exit 1 ;;
esac; done

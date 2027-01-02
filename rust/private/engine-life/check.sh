#!/usr/bin/env bash
# check.sh [lint] [test] [module] [controls] [prove]: every check of this crate but the model (specs/tla/EngineLife.tla). Without words all but `prove`, which needs the tools that prove.sh names.
# test      a liar at every message, each rule by itself, every order of events, and shares for a new group
# module    engine.wasm, in rust/private/target/wasm32-unknown-unknown/release/chronolog_engine_life.wasm. It may import nothing
# controls  takes each rule out once. The test that is named beside it has to fail then, and passes with every rule in place
set -euo pipefail
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
export PATH=$HOME/.cargo/bin:$PATH
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
of=(--locked --manifest-path "$here/Cargo.toml" -p chronolog_engine_life)

module() {
  cargo rustc "${of[@]}" --release --lib --features module --crate-type cdylib --target wasm32-unknown-unknown
  node -e '
    const m = new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))
    if (WebAssembly.Module.imports(m).length > 0) throw new Error("it imports something")
    const has = new Set(WebAssembly.Module.exports(m).map(e => e.name))
    for (const e of ["memory", "engine_room", "engine_said", "engine_said_bytes", "engine_new", "engine_step", "engine_drop", "engine_cost", "engine_deal", "engine_held", "engine_mask", "engine_open", "engine_misfits", "engine_statement", "engine_line", "engine_verdict"]) if (!has.has(e)) throw new Error(`no ${e}`)
  ' "$here/../target/wasm32-unknown-unknown/release/chronolog_engine_life.wasm"
}

controls() {
  local at=$work/private n=0 name file suite test from to c
  for c in shares engine; do mkdir -p "$at/$c"; cp -r "$here/../$c/src" "$here/../$c/Cargo.toml" "$at/$c/"; done
  mkdir -p "$at/engine-life"; cp -r "$here/src" "$here/tests" "$here/Cargo.toml" "$at/engine-life/"; cp "$here/../Cargo.lock" "$at/"
  printf '[workspace]\nresolver = "2"\nmembers = ["shares", "engine", "engine-life"]\n[profile.release]\noverflow-checks = true\n' > "$at/Cargo.toml"
  # Each test passes as things are. Otherwise its failing says nothing
  (cd "$at" && cargo test --offline --release -p chronolog_engine_life) > "$work/all" 2>&1 || { cat "$work/all"; echo "a test fails with every rule in place"; return 1; }
  while IFS='~' read -r name file suite test from to; do
    [ -n "$name" ] || continue
    grep -q "^test $test \.\.\. ok" "$work/all" || { echo "$name: there is no test $test"; return 1; }
    cp "$here/../$file" "$work/whole"
    FROM=$from TO=$to perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$at/$file"
    if cmp -s "$work/whole" "$at/$file"; then echo "$name: its text isn't there any more"; return 1; fi
    (cd "$at" && cargo test --offline --release -p chronolog_engine_life --no-run) > "$work/out" 2>&1 < /dev/null || { cat "$work/out"; echo "$name: doesn't compile"; return 1; }
    if (cd "$at" && cargo test --offline --release -p chronolog_engine_life --test "$suite" -- --exact "$test") > "$work/out" 2>&1 < /dev/null; then cat "$work/out"; echo "$name: $test passes without it"; return 1; fi
    grep -q "^test $test \.\.\. FAILED" "$work/out" || { cat "$work/out"; echo "$name: it isn't $test that failed"; return 1; }
    cp "$work/whole" "$at/$file"
    n=$((n + 1))
  done <<'RULES'
messages fit~engine-life/src/judge.rs~judge~what_was_sent_is_compared~match differ(&l.sent, &l.got) {~match None::<Named> {
dealings fit~engine-life/src/judge.rs~judge~what_was_dealt_is_compared~match differ(&l.held, &l.gave) {~match None::<Named> {
shares of 0 fit~engine-life/src/judge.rs~judge~shares_of_nothing_are_compared~match differ(&l.zeros, &l.gave_zeros) {~match None::<Named> {
what it holds~engine-life/src/judge.rs~judge~a_seat_holds_what_it_was_dealt~if inputs {~if inputs || i < 9 {
the owner's shares apart~engine-life/src/judge.rs~judge~the_owners_shares_are_looked_at_apart~if inputs {~if inputs && i > 9 {
what it sent~engine-life/src/judge.rs~judge~a_seat_sends_what_it_has_to~if !sends(~if i > 9 && !sends(
what it said~engine-life/src/judge.rs~judge~a_seat_says_what_it_got~if !opens(~if i > 9 && !opens(
one polynomial~engine-life/src/judge.rs~judge~what_is_dealt_lies_on_one_polynomial~if !deals(~if i > 9 && !deals(
shares of 0 are some~engine-life/src/judge.rs~judge~shares_of_nothing_are_some~deals_nothing(&l.gave_zeros, &rows.all, i)~true
enough on the owner's polynomial~engine-life/src/judge.rs~judge~a_few_say_nothing_about_the_others~if count >= enough {~if count <= 9 {
k verdicts~engine-life/src/judge.rs~judge~as_many_as_it_needs_say_the_same~>= k {~>= 1 {
both of a pair~engine-life/src/judge.rs~judge~as_many_as_it_needs_say_the_same~v.other == named.other~true
all hear the same~engine-life/src/naming.rs~lies~a_liar_that_says_what_it_should_have_sent~if let Some(named) = differ(&heard, &told) {~if let Some(named) = differ(&heard, &told).filter(|_| n > 9) {
no statement~engine-life/src/naming.rs~lies~a_liar_that_says_nothing_or_rubbish~position(Option::is_none)~position(|s| s.is_none() && n > 9)
rounds that weren't~engine-life/src/naming.rs~lies~a_stop_without_a_reason~filter(|s| far(s)).count() > self.t {~filter(|s| far(s)).count() > 9 {
nothing was wrong~engine-life/src/naming.rs~lies~a_stop_without_a_reason~Failed::Nothing => return Some(self.alone(self.stopper)),~Failed::Nothing => return None,
who sent none~engine-life/src/naming.rs~lies~a_message_of_a_wrong_length_or_none~return Some(self.in_group(Named { one: place, other: *from as usize }));~return Some(self.alone(place + 0 * *from as usize));
the owner's shares~engine-life/src/naming.rs~lies~a_wrong_share_of_the_owners~.map_or(Verdict::Lines, Verdict::Off)~.map_or(Verdict::Lines, |_| Verdict::Lines)
only so many runs~engine-life/src/life.rs~life~in_every_order~ && self.failed <= self.shape.redos~
spares send nothing~engine-life/src/life.rs~life~in_every_order~self.phase == Phase::Runs && self.sits.contains(&seat)~self.phase == Phase::Runs && !self.out.contains(&seat)
who is out stays out~engine-life/src/life.rs~life~in_every_order~!self.sits.contains(s) && !self.out.contains(s)~!self.sits.contains(s)
the first stop~engine-life/src/life.rs~life~in_every_order~Some((*rounds.as_ref()?, *s))).min();~Some((*rounds.as_ref()?, *s))).max();
all halt first~engine-life/src/life.rs~life~in_every_order~(self.halted.len() == self.sits.len(), first)~(self.halted.len() > 1, first)
a seed for each run~engine-life/src/life.rs~life~no_two_runs_have_the_same_numbers~&[SEED, &[0, self.life.failed]].concat()~&[SEED, &[0, 0]].concat()
a cover for each run~engine-life/src/life.rs~life~a_cover_for_each_run~self.words.len() != words + runs * COVER || self.bits.len() != bits + runs * 64 * COVER~self.words.len() < words + COVER
all are done~engine-life/src/life.rs~lies~two_spares_take_the_seats~if self.life.phase == Phase::Done {~if self.now.is_some() {
new shares are right~engine-life/src/renew.rs~renew~covers_that_fit_no_polynomial~right(&words, &w) && right(&lanes, &b) && ~
its own share~engine-life/src/renew.rs~renew~a_holder_deals_its_own_share~nothing_over(&words, &no_w) && nothing_over(&lanes, &no_b)~no_w.len() == no_b.len()
enough new seats~engine-life/src/renew.rs~renew~a_new_seat_that_shows_something_else~if all.len() < 2 * t as usize + 1 {~if all.is_empty() {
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

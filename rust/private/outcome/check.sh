#!/usr/bin/env bash
# check.sh [lint] [test] [controls] [prove]: every check of this crate but the model (specs/crypto/outcome_tokens.pv, pnpm verify:crypto). Without words all but `prove`, which needs
# the tools that prove.sh names.
# test      acts that count and acts that must not, and a run of the engine that opens one
# controls  takes each rule out once. The test that is named beside it has to fail then, and passes with every rule in place
set -euo pipefail
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
export PATH=$HOME/.cargo/bin:$PATH
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
of=(--locked --manifest-path "$here/Cargo.toml" -p outcome)

# The bounds in `Terms::sizes` have a test of their own and no control, since they only repeat those of lib.rs for the maker.
controls() {
  # The folders lie as in the repository, since the tree's crate is found from here
  local at=$work/rust/private n=0 name file test from to
  mkdir -p "$at"; ln -s "$here/../../core" "$work/rust/core"
  for c in shares engine; do mkdir -p "$at/$c"; cp -r "$here/../$c/src" "$here/../$c/Cargo.toml" "$at/$c/"; done
  mkdir -p "$at/outcome"; cp -r "$here/src" "$here/tests" "$here/Cargo.toml" "$at/outcome/"; cp "$here/../Cargo.lock" "$at/"
  printf '[workspace]\nresolver = "2"\nmembers = ["shares", "engine", "outcome"]\n[profile.release]\noverflow-checks = true\n' > "$at/Cargo.toml"
  # Each test passes as things are. Otherwise its failing says nothing
  (cd "$at" && cargo test --offline --release -p outcome) > "$work/all" 2>&1 || { cat "$work/all"; echo "a test fails with every rule in place"; return 1; }
  while IFS='~' read -r name file test from to; do
    [ -n "$name" ] || continue
    grep -q "^test $test \.\.\. ok" "$work/all" || { echo "$name: there is no test $test"; return 1; }
    FROM=$from TO=$to perl -0pi -e 's/\Q$ENV{FROM}\E/$ENV{TO}/' "$at/outcome/src/$file"
    if cmp -s "$here/src/$file" "$at/outcome/src/$file"; then echo "$name: its text isn't there any more"; return 1; fi
    (cd "$at" && cargo test --offline --release -p outcome --no-run) > "$work/out" 2>&1 < /dev/null || { cat "$work/out"; echo "$name: doesn't compile"; return 1; }
    if (cd "$at" && cargo test --offline --release -p outcome --test outcome -- --exact "$test") > "$work/out" 2>&1 < /dev/null; then cat "$work/out"; echo "$name: $test passes without it"; return 1; fi
    grep -q "^test $test \.\.\. FAILED" "$work/out" || { cat "$work/out"; echo "$name: it isn't $test that failed"; return 1; }
    cp "$here/src/$file" "$at/outcome/src/$file"
    n=$((n + 1))
  done <<'RULES'
a slot once~lib.rs~a_slot_acts_once~if acted { return false }~
an index once~lib.rs~an_index_serves_once~if used { return false }~
the slot in the word~lib.rs~a_held_back_act_fails~if !says(&act.word, slot) { return false }~
every owner~lib.rs~no_owner_can_be_left_out~while k < owners.len()~while k < 1
somebody's secrets at all~lib.rs~without_owners_nothing_counts~if owners.len() == 0 { return false }~
as many as owners~lib.rs~nothing_is_shown_beside_the_owners~if act.shown.len() != owners.len() { return false }~
the secret and not its name~lib.rs~names_are_no_secrets~let own = hashes.secret(&secret);~let own = secret;
the bit says which~lib.rs~no_bit_can_be_changed~let on = bit(word, p);~let on = false;
each place of a byte~lib.rs~no_bit_can_be_changed~power(place % 8)~power(0)
a secret for each place~lib.rs~a_word_is_as_long_as_its_secrets~if shown.secrets.len() != places { return false }~
no name too many~lib.rs~an_act_has_one_form~if shown.others.len() != shown.secrets.len() { return false }~
length of a word~lib.rs~a_word_has_a_limit~if word.len() > MOST_WORD { return false }~
a word has a slot~lib.rs~a_word_has_a_slot~if word.len() < 4 { return false }~
the request in the leaf~lib.rs~a_root_is_for_one_request~let out = add32(out, draft);~
the owner in the leaf~lib.rs~a_root_is_for_one_owner~let out = add32(out, owner);~
the index in the leaf~lib.rs~a_leaf_says_its_index~add8(out, &n)~{ add8(Vec::new(), &n); out }
an index for each attempt~lib.rs~a_run_has_its_own_index~on * b.attempts + attempt~on * b.attempts
no more attempts~lib.rs~a_run_has_its_own_index~if attempt >= b.attempts { return None }~
no more slots~lib.rs~a_run_has_its_own_index~if on >= b.slots { return None }~
no slot before the first~lib.rs~a_run_has_its_own_index~if slot < b.first { return None }~
the most slots~lib.rs~a_run_has_its_own_index~if b.slots > MOST_SLOTS { return None }~
the most attempts~lib.rs~a_run_has_its_own_index~if b.attempts > MOST_ATTEMPTS { return None }~
the place in the list~standard.rs~a_path_is_for_one_index~layout::number(step)~layout::number(step - step + 2)
secrets of one index~prepared.rs~secrets_are_for_one_purpose~owner, &index.to_be_bytes()].concat()~owner].concat()
secrets of one owner~prepared.rs~secrets_are_for_one_purpose~&terms.draft, owner,~&terms.draft,
secrets of one request~prepared.rs~secrets_are_for_one_purpose~&terms.draft, owner,~owner,
two names~prepared.rs~a_place_has_two_names~if names.chunks_exact(2).any(|two| two[0] == two[1])~if false
the owners agree~prepared.rs~what_was_opened_has_to_fit~if word.as_ref().is_some_and(|w| *w != says) { return Err("the owners' secrets say different things") }~
only named secrets~prepared.rs~what_was_opened_has_to_fit~if !on && name != two[0]~if false
nothing to do~circuit.rs~nothing_to_do_opens_nothing~vec![(whether, bit)]~vec![(bit, bit)]
the slot in the circuit~circuit.rs~the_circuit_gives_the_secrets_of_its_word~((slot >> p) & 1) as u32~0
the circuit's own slots~circuit.rs~circuits_that_get_no_secrets~if index(&terms.batch, slot, 0).is_none()~if false
RULES
  echo "$n rules, and a test fails without each"
}

[ $# -gt 0 ] || set -- lint test controls
for what in "$@"; do case $what in
  lint)
    cargo clippy "${of[@]}" --all-targets -- -D warnings
    # As a program asks for it, and as it is proved
    cargo clippy "${of[@]}" --lib --no-default-features --features standard --target wasm32-unknown-unknown -- -D warnings
    cargo clippy "${of[@]}" --lib --no-default-features -- -D warnings ;;
  test) cargo test "${of[@]}" --release ;;
  controls) controls ;;
  prove) "$here/prove.sh" ;;
  *) echo "check.sh: no $what"; exit 1 ;;
esac; done

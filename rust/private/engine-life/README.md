# Who lied, and who takes their seats

Package 4C of [PRIVATE_COMPUTE_PHASE2-4.md](../../../docs/PRIVATE_COMPUTE_PHASE2-4.md) §7, for the drawn groups of `gr32-v1`. A run of the [engine](../engine/README.md) failed. The seats say things about
it from which everybody works out one liar, or two seats of which one lied. They are out, who stood by takes their seats, and the run begins again.

```sh
./check.sh                            # lint, tests, the module, and each rule taken out once
AENEAS=… AENEAS_LEAN=… ./prove.sh     # the laws, over src/judge.rs itself
```

**Nobody from outside has reviewed it.**

`engine.wasm` is built here, with the engine in it (`src/wasm.rs`, feature `module`). `packages/derivations/src/split/naming.ts` takes `statement`, `line` and `verdict` from it, and the program `groups` keeps the rest: who
computes, the halts, and what `t + 1` say alike. `Life` and `Member` have the same rules in one automaton, for a host without that program. **Only the tests here run those two, and the renewal.**

## How a run goes

1. All `n` seats get shares from the owner, and with them a cover for each run that there may be (`Dealt`). Seats 1 to `2t + 1` compute. The others send nothing.
2. Somebody stops, or waits in vain for a message. All halt and say whether they stopped (`Event::Halted`). The earliest stop counts.
3. Each who computed says its `statement`, once. If the run failed where the owner's shares come in, each who stood by says its `line`, once.
4. Each of the `n` works out a `verdict`. What `t + 1` say alike counts (`agreed`).
5. One or two are out. Who stood by sits down, and the run **begins again from the owner's shares** with a new seed. After `redos` of that it fails.

What the caller has to do:

- **Statements, lines and events reach all alike and in one order,** by the log or a broadcast. Two honest members with different statements come to different verdicts.
- They needn't be sealed: any member may see them, and they say nothing of a hidden word. Whoever seals has to show that all got the same.
- **Say that a message is missing only after as long a wait as an honest seat's may take.** Otherwise two honest seats are named.
- Give the output away only in `Phase::Done` (`Member::output` holds to that).

## Who is named

In this order: who says nothing that can be read, who claims rounds that nobody played, the two between whom a message is missing or broken, two that say different things about what all had to hear
alike, who says something else about what all heard, who stopped though nothing was wrong, two whose words about a message or a dealing differ, one whose own sums don't fit, and one whose share of the
owner's words is off the polynomial of all others.

**Nobody is named, and the request fails,** if the owner dealt what are no words, or if so many changed their shares of the input that the honest ones and they don't make `2t + 1` on one polynomial.
With `s` who stand by that is so for more than `s` liars of this kind.

## What holds

**Proved about the Rust** (`proof/LifeProof.lean`, over what Aeneas makes of `src/judge.rs`): two honest seats are never named together and none alone (`judge_says`), what `k` seats name has a liar if
fewer than `k` lie (`named_has_a_liar`), and both always end. What an honest seat says is a hypothesis there (`Honest`).

**Proved as mathematics:** a sum with a cover of its own is uniform, and all dealers' sums together say no more than their total (`covered_is_uniform`, `pieces_say_nothing`).

**Only tested:** that the engine makes honest seats say that, and that a liar at any message is found (`tests/lies.rs`, with statements that say the truth and with ones that agree with everybody), the
order in `naming.rs`, `off`, and the renewal. `tests/life.rs` steps `Life` over every order of events. `specs/tla/EngineLife.tla` has the seats around it, and is written beside the Rust and not made of it.

**Only argued:** that statements show nothing of a hidden word (`engine/src/audit.rs` says why).

## New shares for a new group

`renew.rs`, with what `chronolog_shares` has: `2t + 1` holders deal their shares on, and two checks find a wrong one. A renewal that fails names nobody.

# Private computing: what is done and what is open

The system is to be opened for review as one whole (owner, 2027-01-01). This file is the list.

## When a piece counts as done

1. Built as its document says, with no stub and no part that only tests call. A document that says otherwise is corrected.
2. Its tests, models and proofs run in the checks of its repository, and pass. Each rule has a control that fails without it.
3. It is reached end to end from what a person uses (a command of Chronolog OS, a page, a ledger), in a test that runs the real parts together.
4. Somebody who did not write it has reviewed it.
5. What it assumes, what it hides and what it does not is written where a user and a reviewer find it.

## For the review as a whole (last)

- One entry document: the claims, and for each what holds it (proof, model, test, or nothing but argument).
- Every construction of our own listed for a cryptographer, with the code and vectors.
- The threat model, what is not defended, and what was never measured (phones above all).
- One command for each repository that runs every check from a clean checkout.

## Open

| Item | Where | State |
|---|---|---|
| Phase 1 A: run requests and sealing | Chronolog `derivations` | built, tests and ProVerif pass; not reviewed |
| Phase 1 B: execution claims | `$builders` release 9 | built; tests, property test and two TLA-ts models pass; released in 0.24.0; not reviewed |
| Phase 1 C: executor and sandbox | chronolog-os `3a0dec16` (local) | built; 17 tests and its model with 8 controls pass; not reviewed |
| Phase 1 D: commands, `--on` | chronolog-os `fb268046` (local) | built; tests pass on 0.24.0; `--peers` refused until F is wired in; not reviewed |
| Phase 1 E, F: one compute contract, kit | ledger `a13bb54` | built; `check:all` passes on published packages; not released; not reviewed |
| Phase 1 G, H: agent subtasks, one paid run end to end | ledger | after E, F |
| Relay, with other relays and Tor as settings | `packages/relay`, tendriller | built in both, tests pass; a replay fault its model found is fixed; pushed. Dormant until gateway keys and `RELAY_READY=true`; laws of `rules.ts` unproved |
| Phases 2 to 4: the cores | `rust/private/{runs,standing,shares,draw}`, `@chronolog/derivations/{modes,standing}` | built and proved; lint and tests in CI, proofs not |
| Phase 2B: program `tasks` | `rust/private/tasks-program` | built; tests, property test and `Firing` with five controls pass; its rules proved (7 theorems). Module: `@chronolog/derivations/tasks.wasm`, not released yet |
| Phase 2C: task runner, `every` | chronolog-os `60a499a7` | built; tests, among them one against the real `tasks.wasm` in a log, and TLA-ts models with controls pass; tasks run on a time or when a signed row changes. Not built: rows given to a run, acting and paying |
| Phase 2F: asking the outside, receipts | chronolog-os `fcd45d30`, `docs/MODEL_RECEIPTS.md` | built; `every --ask`, keys stay with the executor, tests and a model pass. A receipt is the executor's word alone, and a standby that steps in pays a call again. Not built: measured receipts for open-weight models (TOPLOC), which need GPUs |
| Phase 2D: contract `tasks` | chronolog-ledger `7236253`, spec 32 | built; 26 theorems, `StandingTasks` with seven broken variants, and the contract run natively, in the runner and in Lean; `check:all` passed. Not built: kit and desk (2E), spot checks paid to a standby, tasks that run on a row change. A bill nobody asks about is paid |
| Phase 3B, 4C: engine for split data, seat replacement | `rust/private/engine`, `rust/private/engine-life`, `bench/split` | built; engine: tests with a liar at every message, 14 controls, 45 theorems. Replacement: who lied is named and who stands by takes the seat; tests, 29 controls, 32 theorems and `EngineLife` with seven mutants pass. **Naming costs drawn groups about a fifth more traffic**: a 32-bit `split` among 27 seats is 2.2 KB, over the 2 KB gate. `engine.wasm` has the audit, and sessions and program use it (§6.5). The renewal of shares is run by tests alone. Own cryptographic combination, **not reviewed**: an internal review of 2027-01-02 ended without findings either way |
| Phase 3D: sessions of a group | `@chronolog/derivations/split` (`65c341f67`) | built for three named seats, whose tests and TLA-ts model with twelve broken variants pass, and which run against the real `groups` program in a test. Drawn groups (`drawn.ts`) run from the draw to the output: real seats, engine and program in a log, among them a silent seat and a liar in the engine and in the mask round, who are put out in the log, and a seat that stood by brings the run to its output; models `GroupReveals` and `SeatWait` with their broken variants. The tests and models pass (2027-01-02). A failed run costs at most one honest seat per liar its place in that request, or two where not enough say the same; with `d` spares it survives `⌊d/3⌋` liars of the worst kind, one at 31/13/4. Not built: drawn groups with the data of several, kept groups; outputs for the log or another id (of named seats the program refuses them). Any two of the three outputs open, with a model of its own (`GroupOpens`, six mutants). No command here drives it |
| Phase 3E, 4B: program `groups` | `rust/private/groups-program` | named and drawn groups: tests on a log with a real drawn seed, `GroupLife`, `ExecutorCall` and `GroupKept` with their mutants and 18 theorems pass. A seat that is out is first replaced by one that stood by, without new shares. No session writes `took`, `renew` or `keep` yet. Module: `@chronolog/derivations/groups.wasm` |
| Phases 3S, 4D: names of executors, and asking without a name | `rust/private/groups-program/src/names.rs`, `@chronolog/derivations/split` (`standClaim`, `askClaim`), `PRIVATE_COMPUTE_PHASE2-4.md` §5.7 | written for domains with `hidden`; the program's tests, `HiddenNames` and `HiddenAsks` with their broken variants and 4 Lean theorems pass. On a log with real proofs, people stand, ask, are drawn and compute without the log having who they are. §5.7 has the table of what a reader of the log learns. **The circuit wasn't reviewed from outside**, so nothing of it may be called private. Not built: a call in `peer-session` that gives a device its own seat, a lease among one's devices, a device that has to use the relay, all that pays (the ledger's contract `hidden`, asks from a purse, pay to sealed names) |
| Phase 3F: seat commands | chronolog-os `65f6a8ed`, `docs/PRIVATE_RUNS.md` | `serve --split`, `run --private`, `run fetch`: tests with real seats, program, compiler and engine pass. One owner, named seats. A seat that changes its key between the sealing and the ask fails that run. Not built: `every --private`, several owners |
| Phase 3I: prepared secrets | `rust/private/outcome` | built; tests, 32 controls, 11 theorems and `outcome_tokens.pv` with four controls pass. Not called by `tasks` or `groups` yet |
| Phases 2 to 4: the rest | `PRIVATE_COMPUTE_PHASE2-4.md` | not built: reads, acting and paying in the runner, kit and desk for tasks, the contract for group work, comparison with MP-SPDZ, sessions that renew shares, executor app |
| Hidden payments, and names that are paid | ledger Spec 13, 28 §6 and §7 | in the phase plan. Asking unpaid without a name is above |
| Phase 5: matching and scoring under one's own key | `rust/he`, `packages/he`, `rust/he/match-program` | primitives built, tests pass; laws tested not proved. Between two devices of a log (HOMOMORPHIC.md §10.5): program `match` with native tests, sessions `MatchAnswerer` and `MatchAsker`, `match-step.tla.ts` with six broken variants, and a test with the real modules on a real log, which pass. A cap counts the asking device, not the person; `all` bounds all of them in a period. Not built: the command in chronolog-os, counting by person. Not reviewed |
| Phase 6: secret programs, circuit compiler | `rust/secret` | built, modules in `@chronolog/derivations` (`secret-compiler.wasm`, `secret-programs.wasm`); tests, random programs against wasmi and 3 Lean theorems pass; interpreter translates with Aeneas but 11 std axioms remain and nothing is proved over it |
| Phase 7: logic on encrypted data | `rust/he/logic`, `rust/secret/compiler/src/keyed.rs`, `Logic` in `packages/he`, [HOMOMORPHIC_LOGIC.md](HOMOMORPHIC_LOGIC.md) | built; tests, a Rust program taken through the compiler to an opened output, and equal bytes natively and in WASM: any circuit of phase 6 on one person's encrypted bits, 129 ms for each gate on one busy laptop core (a 64-bit comparison 8.6 s, measured). Our own composition with OpenFHE's parameters, **not reviewed**. A made-up output is found only by evaluating again. Not built: a run request, carrying the 31 MB key, several cores, BGV before it, GPUs, keys held by several |
| Phase 8: a tolerance that marks nobody | `rust/private/runs/src/shape.rs`, `rust/private/groups-program`, `askingFor` in `@chronolog/derivations/split`, `PRIVATE_COMPUTE.md` §12.8 | written, **not run yet**: a domain offers one tolerance or a few, and takes no other. The number itself stays known to seats, signers, readers and whoever watches the traffic, and §12.8 says why no commitment would change that. Three theorems, `HiddenTolerance` with five mutants, and a test on a log. No command calls `askingFor`, as none drives drawn groups yet. Not built: own seats with dishonest-majority protocols (§12.2) |
| Cheaper proofs | `PROOF_COSTS.md` | studied, M2 run. To build: larger tables (4.1a, needs new pins), disputes by one proved step (4.2), a BLAKE3 call (4.3). To measure: M3 on a large machine |
| Keyholder rounds (ballots, statistics, auctions) | `rust/he` | part built: no comparison with the draft's vectors, no bad-seat tests, no wasm operations, nothing in the `he` program, no second reference |
| Sealed entries and condition release in sessions, preset `he` | `peer-session` | waits for the rights rewrite |
| Ledger contracts: ballot, statistics, sealed-bid auction (Spec 30) | ledger | not started; Spec 30 is to follow `HOMOMORPHIC.md` |
| `he` and `he-keyholder` tools, scoring | chronolog-os | not started |
| `he-seal` and the proved-ciphertext path | `rust/he/seal` | superseded by rounds: remove, unless the proof study gives it a use |
| CI steps for all of the above | both | partly |
| Releases, then pins downstream (Namlu, tendriller, browser, OS) | all | Chronolog waits for a first npm publish of `@chronolog/he` |

## Only outside this work

A cryptographer's review; times on real phones; a lawyer on payments nobody can see; people who run the first executors and checkers.

# Private computing: what gets proved, by what, and when

Status: plan, 1 January 2027. Nothing here is built. It goes with [PRIVATE_COMPUTE.md](PRIVATE_COMPUTE.md) ("PC" below). What is said of existing tools was read in both repositories on that day; no proof, test or build was run for it. Numbers are quoted from the documents named beside them, or marked **(calculated)** where they were worked out for this text. Paths starting with `crates/`, `formal/` and `scripts/` are the ledger's (`chronolog-ledger`), all others Chronolog's.

---

## 1. In short

- **No new prover, and no new proof in Dafny, Tamarin or Rattle.** Three tools do the work: **Lean over the Rust that runs** (Charon and Aeneas), **TLA** for what several parties do in some order, and **ProVerif** for the two sealed messages. Everything else is a comparison between two implementations.
- **The rule that makes this possible: every decision of this system is a small pure Rust function.** Floors, deadlines, shares, draws, risk numbers, noise bounds and the compiler's core go into `no_std` crates without strings or I/O, as `rust/core/grants` and `crates/contracts/dispute` are. The device, the reducer, the contract and the page call the same one. A rule written a second time in TypeScript has no proof.
- **Much of phase 1 is proved already.** `dispute` has the life of a challenge, `compute_sla` the arithmetic of bonds, `rights` the limits of a bounded power, `formal/lean/ChronologLedger/Claims.lean` that a false claim has a step nobody can show. The new contract is put together from these.
- **Re-running stays the ordinary check. A succinct proof is for disputes, and for private inputs that no checker may see** (§6.1). Today it costs 6 s on a laptop for a million units of fuel, and a billion, a few seconds of plain running, costs about 1.5 hours.
- **The constant-time checker leaves the trusted part.** If the compiler is the Wasm interpreter run over wires in place of numbers, a program that branches on a secret has no circuit at all. One theorem about the interpreter replaces a verified type system and a validator of translations (§5.10).
- **Ten statements of the design don't hold as written** (§3). Three would cost money or privacy: the bond rule, the bound on redos, and Shamir sharing of 64-bit numbers.
- **What no proof here gives:** that executors don't collude, that anybody erased anything, that a hosting declaration is true, that MP-SPDZ's code is right, or that lattice problems are hard (§7). A page that shows a risk number has to show the assumption beside it.

---

## 2. What there is

| Tool | What it does today | Tie to what runs | Use here |
|---|---|---|---|
| **Lean over Rust** (`scripts/contracts.sh prove`) | translates 13 bases and proves their laws; refuses holes, warnings and any axiom beyond Lean's three. Mathlib is in its library, so finite fields and polynomials are at hand | the proof is about the source that is compiled. Charon, Aeneas and rustc are trusted | the main tool |
| **Lean, written from the specs** (`formal/lean`) | the independent evaluator, compared with Rust and the module on shared and random cases. `Places.lucky_draws` and `Places.bad_group_draws` already bound chances by counting | vectors | the draw; counting arguments |
| **TLA+** (TLC, TLA-ts) | 58 models in Chronolog and 14 in the ledger, each with configurations that leave one rule out and must fail | none: a side model | order and interleaving |
| **`*.tla.ts`** (TLA-ts alone) | one so far, `Wake.tla.ts`, over the real functions of `packages/runtime/src/wake.ts` | runs the code itself | wherever the deciding code is TypeScript |
| **LemmaScript and Dafny** | four files: `quorum.ts`, `sums.ts`, `review-core.ts`, `u256.ts` | proves that very text | nothing new. The owner agreed to move these to Lean |
| **Rattle** | proofs about the bytes of submitted programs, which every member checks | the strongest there is: no compiler trusted | only for programs that somebody submits under a law |
| **wasm-native proofs** ([WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md)) | a hash-based proof that a Wasm run has a given name ([RUN_STATEMENT.md](RUN_STATEMENT.md)); hides input and output if wanted; whole runs and chains of slices. Contracts can check one (`state.zk_verify`) | the reference's rules. Its own soundness is argued, tested and **not reviewed outside** | verdicts (§6.1) |
| **ProVerif, Tamarin** (`specs/crypto`) | five small models, among them `mlkem_secrecy.pv` and `hidden_authors.pv` | none | two new ProVerif models |
| **Provable pages** ([PROVABLE_APPS.md](PROVABLE_APPS.md)) | the owner's `means` gives the sentence of each command; `SameEffect`, `noHiddenTerms`, `twoRunNonInterference` | the checked term is what runs | what a person is shown before sealing |
| **`scripts/passed.ts`** | remembers what passed by a hash of all it rests on | — | Chronolog's `verify:formal` has nothing like it (§6.7) |

**Not there, though one might think so:** Aeneas is not used in Chronolog yet (`docs/POWERS.md` §12.1 plans it for `grants`). Nothing is proved about `rust/he`. `$builders` has no deadline and no bond. `compute`, `jobs`, `solvers` and `watch` are not proved themselves; `compute` and `watch` rest on proved bases.

---

## 3. Statements of the design that don't hold as written

Found by trying to state them as theorems. Each needs a change of PC before code.

| | PC says | What is wrong | Put in its place |
|---|---|---|---|
| F1 | §8.1: bond at least `gain / spot` | True of **one** open claim and honest checkers. With one bond over `m` wrong claims the expected loss stops at one bond: at `spot` 2% and 100 claims the gain is 100 and the loss 43 **(calculated)**. A drawn checker may also be a friend | lock a bond **for each open claim** (`compute_sla` has `lock_bond`), at least `gain / (spot · h)`, with `h` the assumed share of honest checkers |
| F2 | §6.5: at most `t` redos can be forced | True only if those excluded are **not replaced**. Each replacement comes from the draw and may be dishonest too. Each dispute may also cost an honest member | the limit is a number in the request. After it the run fails and says so |
| F3 | §5.1, §6.1: Shamir (ATLAS) for 21, and §3.1: output equal to the Wasm's bit for bit | Wasm counts modulo 2^64. Shamir needs a field, or a Galois ring with enough points: degree 5 for up to 31 seats. ATLAS is given over fields. In plain `Z_2^64` most sharings and their checks are unsound, since even numbers have no inverse | choose before phase 4: a Galois ring, or a prime field with a proved range for every number, and refusal where there is none |
| F4 | §6.4: one random combination catches a bad dealing except with chance `1/|field|` | Right in a field. In `Z_2^64` an error of 2^63 passes half the time | follows from F3: the chance is one over the number of exceptional points, so it is repeated. 2^-40 takes 8 times with 32 points |
| F5 | §8.2: the program compares hashes, as `watch` decides by re-execution | `watch` really executes the step. Comparing two hashes shows that two people disagree, not who is wrong | a verdict needs a judge: §5.3 |
| F6 | §6.6: Shamir groups continue with any `t + 1` | They *keep* with `t + 1` and *compute* with `2t + 1`, as §6.1 and §12.7 say | strike the sentence |
| F7 | §3.2: a mode is never lowered | The modes have no order. `keyed` under keyholders, `split` among 21 and one's own server trust different people, and none is above the others | compare **who can read** (§5.1) |
| F8 | §6.2: at most `⌊n/4⌋` of a provider; §6.3: at most `⌊(k−1)/2⌋` | two rules; they differ for 31 seats with `k = 13` (7 and 6) | one function |
| F9 | §8.1: accepted without an entry, and §9.4: content fetched only when challenged | an executor can keep the content back. Then nobody can check, and time runs for the executor | a question "show the content" that counts as lost if unanswered, as `Asks::Data` in `watch` |
| F10 | §10.3: at most 24 bits a query | True for what the *numbers* give. The other half, `α`, hides `b` only if RLWE is hard, and bits add up over queries | state the two parts apart, and count by person over all queries |

---

## 4. Where the decisions live

| Crate | What | Who calls it |
|---|---|---|
| `rust/core/runs` (new) | form of `runs`; `readers`, `no_weaker`; derived shape from `withstand`; provider cap | device before sealing, reducers, `chronolog_proc.spawn`, the contract |
| `rust/core/runs::risk` | the chance that a drawn group can read | every page that shows one, and the contract's minimums |
| `rust/core/runs::drawn` | who is drawn, and who comes next | executors, contract, checkers |
| `rust/core/shares` (new) | dealing, checking and resharing of our own sharings | device, executors |
| `rust/he/bounds` (split out of `bgv.rs`) | noise bounds, largest flood, bits per answer | `rust/he` itself and the kit |
| `crates/contracts/dispute`, `compute_sla` | extended | the compute contract |
| `rust/core/wires` (phase 6) | the interpreter over a kind of value | the compiler, and tests with plain numbers |

The ledger uses Chronolog through its npm release and copies only the state tree's crate. Its contract needs `runs` **in Rust**. Either that crate goes the same way (word for word, with `SOURCE.md`), or the contract asks a small module. I propose the first, and its `AGENTS.md` has to say so.

---

## 5. Component by component

In each table: the property, what shows it, and how it touches the code. **Lean** means Lean over the running Rust unless said otherwise. **Before value** marks what has to stand before anybody relies on the phase.

### 5.1 The field `runs`, and the floor (phase 1)

**What is compared.** `readers(r)` is a description of every coalition that can read the input: the named server; any `k` of a drawn group; `f + 1` keyholders; the key's owner; and what `leak` gives to whom. `no_weaker(a, b)` holds if each coalition that can read under `a` can under `b` too. Two runs may be incomparable, and that counts as **weaker**. So going from one mode to another is always a new question to the person, except where it is in their floor.

| Property | By |
|---|---|
| `no_weaker` is reflexive and transitive, and it means just that inclusion (**before value**) | Lean |
| A step from a request to a redo, a replacement, a resharing or a child keeps `no_weaker`; so does any chain of them | Lean: a relation `Step`, and the theorem by induction, as `always_kept` in `DisputeProof.lean` |
| A device seals only if the request is within the floor of that data; no answer of the log, a server or a program changes a floor | Lean for the decision; the call is one function that returns the sealing key's context, so that sealing without it has no key to use |
| A sealed input opens under this request's id alone | §5.2 |
| A claim counts only in the request's mode | Lean for the check; the property suite of `$builders` with a mutant |
| What the log shows of a request depends only on its public part | by form: the entry is made from a `Public` record and sealed bytes, and takes nothing else. A property test makes the same request with two inputs of one length and compares all but ciphertexts and hashes |

*Honestly:* the last line is noninterference for what we write into an entry. It says nothing about times, network or the size class. And the log can show in which mode a claim says it ran, **not that the executor told nobody**.

### 5.2 Sealing to an executor, and shares to a group (phases 1, 4)

| Property | By |
|---|---|
| Whoever lacks the executor's key learns nothing of an input; a box for one request, seat or index opens under no other; the executor knows which request it is for | **ProVerif**, `specs/crypto/run_input.pv`: two requests, two executors, one of them corrupt. Controls that must fail: no request id in the key, no index, a disclosed key |
| Two inputs of one length look alike to everybody else | the same file, as an equivalence. ProVerif is run that way here already |
| The Rust and TypeScript derive the same keys and bytes | vectors; the sealing of `@chronolog/crypto` is used and no new one written |
| A member convicted over a box was wrong, and so was a dealer | TLA: the rules of `KeyholderCeremony` (boxes opened on complaint), with a second instance for shares |

*Assumed:* ML-KEM-768, AES-256-GCM, HKDF, and a good source of random numbers on the device.

### 5.3 Execution claims, challenges and spot checks (phase 1)

**The life of a claim is `dispute`'s.** Posted, asked about, answered or struck, standing. There are three questions: *show the content* (F9), *show the run* (a proof or a slice, §6.1), *somebody else found another output*.

**Who judges**, in this order, and the verdict says which it was, in the words that [RUN_STATEMENT.md](RUN_STATEMENT.md) has:

1. `executed`: the log runs it, if it fits into a step's fuel.
2. `proven`: whoever is right brings a wasm-native proof of a run with the same **question** hash. If its answer is another one than claimed, the claim is false. Needs nobody's word.
3. `claimed`: a quorum of drawn checkers. It is somebody's word, stays open to a proof for a set time, and a bond lost by it waits that long.

| Property | By |
|---|---|
| A claim stands only if its time ran out with no question open, and everybody had their whole time to ask, after the content was shown as well (**before value**) | Lean: `stands_says`, `time_to_ask` and `never_stands` hold for `dispute` now. To add: the question for content |
| After a question, silence of the executor loses, never pays (**before value**) | Lean: `answer_or_strike` |
| A true claim is never struck by `executed` or `proven`, if the executor answers in time | Lean, from the soundness of the two judges as a hypothesis that the theorem names |
| One step of a false chain can't be shown | Lean: `Claims.false_claim`, there. Its steps are to be those of a job (§6.1) |
| A re-check is picked only after the claim is final, and nobody has a grip on the pick | TLA: `Draw` has the seed's part. New model `RunClaims`: claim, final, seed, check, challenge, late content, two challengers, a clock that is off. Mutants: pick before final; no question for content; acceptance while one is open |
| Cheating doesn't pay (F1): with a bond locked for each claim, the expected loss is at least the gain for any number of claims | Lean, a statement over whole numbers by counting, with `spot` and `h` as premises |
| Challenging oneself doesn't pay | Lean: `shares_says` has it, half is gone |

*Liveness:* no claim hangs for ever, because each state has a time after which anybody may move it on (Lean, per state). That somebody does is an assumption, paid for and not proved.

### 5.4 The compute contract (phase 1)

One program in place of `compute`, `compute_sla`'s contract, `jobs` and `Subtask`, with a base that puts `dispute` and `compute_sla` together.

| Property | By |
|---|---|
| **Nothing is made or lost**: escrow, bonds, fees and what is destroyed add up at every step of any order of steps (**before value**) | Lean, a relation `From` over the base, as in `DisputeProof.lean`; and the book checks by itself whatever the contract answers (`Strike.nothing_is_made`) |
| The executor is paid only for a claim that stands, once, and never more than the escrow (**before value**) | Lean |
| A bond leaves only what isn't locked; locks are at least the sum over open claims (**before value**) | Lean: `lock_says`, `withdraw_says`, and a new one over lists |
| The asker gets everything back if nobody claims by the deadline, **and the fault is counted** | Lean |
| A run is paid once although redone; the next executor gets its own deadline | Lean and `RunClaims` |
| No arbitrator: no wish moves money by one key's word | Lean over the wish's outcome, in the manner of `no_other_part_moves_money` in `PowersProof.lean` |
| Batched pay: for each executor and period one settlement, which pays the sum of accepted leaves, each once | Lean. The tree is `Claims.InTree`, and the period is the key of a row |
| A minimum of the domain is kept by each ask that is taken | Lean: it is `no_weaker` against the domain's minimum |

**The laws of `compute_sla` stay,** each in the new base or with a stronger one in its place (`docs/POWERS.md` §12.1 has that rule). The specified table of old and new theorems is part of the commit.

### 5.5 The relay (phase 1; `packages/relay`, being written now)

| Property | By |
|---|---|
| The relay learns no content and the gateway no address; a request can't be answered by another's answer; a key of one day opens none of another (**before anybody is told that they are anonymous**) | **ProVerif**, `specs/crypto/relay.pv`, with equivalence between two askers who swap requests. Controls: relay and gateway corrupt together must break it; so must a key that is shown to one reader alone |
| Nothing but the sealed body goes on, and nothing is logged | a test through the real handler: every header, address and error path in, and what comes out and what is written compared with a list |
| No fall back to a direct connection | `relay.tla.ts` over the real choice of the path, if that is a pure function; else a property test. "No relay there" has to end in an error in every state |
| Sizes come in classes | a test over all sizes at the borders |

*Not provable:* that relay and gateway don't compare notes; how well times hide somebody; how large the crowd is.

### 5.6 Standing tasks and bounded authority (phase 2)

| Property | By |
|---|---|
| A task never spends more than its total, its period's limit, or to others than it may, in whatever order things come (**before value**) | Lean: `never_more_than_the_total`, `never_more_in_a_period` are proved over `rights`. They come anew over `grants`, for a whole line of powers. **Build on that and write no limit of its own** |
| A task can't widen its own power, nor can its program, its executor or a replacement | Lean: `NoEscalation` of `grants`; the task's id is the holder |
| Each due time fires at most once, and an act happens at most once for it, also with a redo | Lean for the row (one key for task and due time), TLA for the race: model `Firing`, with two firers, a late one, an ended task, one that is changed meanwhile |
| What was due isn't forgotten: after `grace` the turn passes on and a fault is counted | `Firing`; the order of turns is `drawn`'s |
| The executor's own timer neither forgets nor spins | `Wake.tla.ts` proves this of `wake.ts`. Executors call that function |
| An act uses only an output whose run is accepted or whose opening is in the request | Lean in the contract, mutant in `RunClaims` |
| A receipt says what it is | its basis is `claimed`, always. TOPLOC and repeats get a statistical test with a measured rate of false alarms, **no proof** |

*Liveness* is conditional: it fires if at least one drawn executor of some later turn is honest and online.

### 5.7 Sharing, and the draw of a group (phases 3, 4)

**The draw.**

| Property | By |
|---|---|
| Everybody works out the same group; one seat for a person; the next one is the same for all | Lean over `drawn`; compared with the evaluator in `formal/lean` |
| The asker can't steer it | TLA: `Draw`, with the request final before the seed. Mutant: the seed of the same period |
| The provider cap holds for what was *declared* | Lean |
| **The risk shown is never below the real one** (**before value**, since people decide by it) | Lean, §5.12 |

**Our own sharing** (MP-SPDZ's inside isn't ours):

| Property | By |
|---|---|
| Any `t` shares say nothing: for each secret the same number of dealings gives them | Lean with Mathlib, a bijection through interpolation. For three parties a masking |
| `k` shares give the secret back, and the wrong number of them gives an error | Lean over `shares` |
| A dealing off the polynomial passes the check with at most one in so many of the draws (F4) | Lean by counting, in the form of `lucky_draws` |
| Resharing keeps the secret and the threshold; `t` of the old and `t` of the new together say nothing | Lean for one resharing and by induction for a chain. *Premise: shares of a dealing that was replaced are refreshed, so no coalition has more than `t` of any one dealing* |
| Redo, replacement and refresh in any order keep that premise; the number of redos has a limit (F2); never below `c + 1` readers | TLA: model `GroupLife`, with a few seats and an adversary who keeps every share it ever had. Mutants: old shares reused; replacement without refresh; the disputed pair kept; weaker shape in a redo |

*Erasure is a premise of all of this and can't be checked.* So `GroupLife` has to show what happens without it: which coalitions can then read, which is what the page tells people.

### 5.8 Cheating inside the computation (phases 3, 4)

| Property | By |
|---|---|
| The check at the end finds an added error with chance at least `1 − 2^-s` | **literature**, for MP-SPDZ's protocols. We pin the version and the parameters, and prove nothing. A proof of somebody else's C++ isn't within reach |
| Nothing opens before all checks passed; an abort shows no output | tests with an engine that is made to lie at each message of a small program; TLA (`GroupLife`) for what we do around it |
| Of three named seats any two outputs give the right one or nothing, and the honest two always give it | TLA (`GroupOpens`, with a mutant for each rule); tests with every lie of one seat in `split.test.ts` |
| What `c + 1` of a drawn group settled is the right output, an honest seat has it, and a request has one | TLA (`GroupReveals`, with a mutant for each rule). That two polynomials of degree `t` share at most `t` points is taken as given there; that shares which don't fit are refused is tested in `engine/tests/ends.rs` and `drawn.test.ts` |
| Two members in dispute are both excluded, and an honest pair never is | Lean for the function over what the seats told (`judge_says`, `named_has_a_liar`); TLA (`EngineLife`, `GroupKept`). That a liar goes too whenever a seat gave up waiting is `SeatWait`, on the premise that honest seats reach each other in time (§6.5 of the plan). The round of the masked outputs is judged in `naming.ts` and only tested |
| The abort doesn't depend on a secret | literature, for additive errors. **Rule:** no protocol with garbled circuits or OT without reopening this line |
| Multiplication with abort on the keyholders' subsets (PC §6.6), if it is built | it would be ours: Lean that every product term has an honest member, and that a differing post stops the run, over the Rust; then outside review |

A second line of defence that costs little: on request the group also runs the program on public inputs mixed in at random. It catches an engine that is *wrong*, not one that is *curious*.

### 5.9 BGV matching (phase 5)

| Property | By |
|---|---|
| **The answer decrypts to the score**: noise of product, fresh zero, flood and switching stays under the limit, for every allowed vector and shape (**before value**) | Lean over `rust/he/bounds`. `bgv.rs` states its bounds in comments and checks `Nu`; the theorem ties both to the ring: coefficient `d − 1` of `a · reverse(b)` is the dot product, and the norm of a product is at most the product of norms |
| **What an asker can learn from the numbers**: whatever it sends, guessing `b` after `r` answers succeeds at most `(Q / (2B + 1))^r` times as often as before (**before value**) | Lean by counting: each answer is one of `Q` values and has the same chance `1/(2B+1)` or 0. This is stronger to act on than mutual information and covers askers who choose by earlier answers. With `t = 2^24` it is 24 bits an answer (calculated) |
| How close an honest asker's view is to one without `b`'s noise: at most `X / (2B + 1)`, the 47.7 and 59.9 bits of PC §10.2 | Lean by counting, over the same function |
| No more than `r` answers for a person in a period, over all their devices and keys | Lean: `never_more_in_a_period` once more. **The count is B's own row**, written before the answer goes out. TLA-ts over the real function for a crash between the two |
| One key for each query if anything computed from the answer goes back | by form: the key is taken by value and used up. A test that a second use doesn't compile or is refused |
| The evaluation is the same everywhere, so anybody can check it | the Python reference, vectors, and the module in three engines |

*Assumed:* RLWE with these parameters, for `α` and for A's vector. *Not given:* that B's answer is right (PC §10.4). `noise.py` stays a cross-check; no shown number comes from it.

*Built, 1 January 2027:* the whole-number rules are `rust/he/src/bounds.rs`, `no_std`, no allocation, `u128` with checked operations, ready for Aeneas. Until the prove tool is in Chronolog (§6.2) their laws are **checked, not proved**, in `rust/he/tests/matching.rs`: the room is `bgv::nu_room` and the largest that decrypts; `X` is what `bgv`'s rules give; for every shape taken, decryption holds at `X + B` and fails one above, the distance is below 2^−40, and `Q/(2B + 1)` is `t` to within 2^−30; each value of `β` has probability `1/(2B + 1)` or 0, counted in full over small odd moduli; the cap never lets more than `cap` answers out in a period however the calls are split. The key is taken by value in `matching::open`. The same rules are written apart in `rust/he/ref` and compared byte for byte.

### 5.10 From Wasm to a circuit, and constant time (phase 6)

PC §5.3 has a checker in the manner of CT-Wasm, a compiler and a test. That would mean a verified type system, an unverified compiler, and a validator between them. **Smaller:**

1. **One interpreter in Rust, generic over what a value is.** With plain numbers it runs the program. With *wires* an operation on two known numbers gives a number, and one with a wire appends a gate. Loops unroll by themselves, since what steers them is known.
2. **A branch, an address, a length or a trap that depends on a wire stops the compiler** and names the line. Nothing more is needed for constant time: the circuit exists before any secret does, so what it does can't depend on one.
3. **One theorem:** for all public inputs and all secrets, evaluating the circuit that came out gives what the interpreter gives with numbers.

| Property | By |
|---|---|
| The theorem of 3 (**before value** of a compiled program) | Lean over the Rust: induction over steps, one lemma for each of the whole-number operations. This takes the place of translation validation |
| The interpreter does what Chronolog's reference does | it starts from the instructions of `proofs/system/compiler` (`ir::Op`), cut to those that a circuit can have: no floats, no calls out, no threads. Compared with the reference on random programs and the corpus. **Tested, not proved,** like the lowering of the proof system |
| Gadgets for comparing, shifting and dividing by bits | Lean for every width used. Lean's fast bit-vector tactic `bv_decide` brings an axiom that our checks refuse, so these are ordinary inductions |
| The circuit file means for MP-SPDZ what it means for us | each release: our evaluator, MP-SPDZ and the Wasm on the same public inputs, all gates covered |
| A request can't call a secret public | inputs are secret unless the request says otherwise, and only outputs that it names are opened (§5.1) |
| The compile itself was honest | it is a derivation. It may also be *proved* once as a wasm-native run, as translations are today |

*Open, and to be tried first on ten instructions:* whether Aeneas takes an interpreter that is generic over a trait with memory in it. If not, the same theorem is stated of two separate functions; if that fails as well, a validator for single programs comes back. *Cost:* unrolling makes circuits as long as the run. Loops with the same body need a form of their own, as a second step with its own lemma.

**The crate `chronolog-secret` and a static check in the editor stay, for people:** they say early what would be refused. Nothing trusts them.

### 5.11 Keyed logic, task keys, hiding the tolerance (phases 5, 7, 8)

- **Task keys opened for named outputs:** the keyholder models have who may open what (`KeyholderLabels`, `KeyholderRounds`). One more kind of subject, with its mutants: another output, a run not accepted, twice.
- **TFHE-style evaluation:** the chance of a wrong bit comes from a calculation (HOMOMORPHIC_LOGIC.md §4), whose variances a test checks. Results go by re-running, which needs bit-exact evaluation in three engines. No proof planned.
- **A tolerance that says nothing of its asker:** no commitment and no proof, since the seats know it and one of them is enough to tell (PC §12.8). Lean over `rust/private/runs/src/shape.rs`: whoever takes an offer gets at least what they wanted (`offer_is_enough`), two whose wishes no offer tells apart take the same (`wish_hidden`), and a domain with offers takes nothing else (`nothing_else`). `HiddenTolerance` in TLA: two people with different wishes leave the same behind, with five rules each left out once.

### 5.12 The numbers that people are shown (from phase 1)

`risk(n, k, pool, bad)` gives the chance as a power of two, **rounded up**, for drawing `n` *different* people. It compares shapes. `risk_of(parts, k, bad)` is the figure for a group that was drawn, where the limit for one provider bends the chances ([phases 2 to 4](PRIVATE_COMPUTE_PHASE2-4.md) §6.2).

| Property | By |
|---|---|
| The result is at least the share of all groups with `k` or more bad members | Lean by counting subsets. `bad_group_draws` exists and isn't enough: it counts draws with repetition by a sum that is too large, **7.4 times** for 11-of-21 at 20% and **38 times** for 13-of-31 (calculated). Too large is safe, but a page shouldn't frighten by that much, and comparing shapes by it gives a wrong order |
| `risk_of` is at least the share of bad groups for any spread of the bad ones over the parts, each set of a part's people being as likely as any other | Lean |
| The draw can't tell people of one part apart | Lean: the same seats, whoever of a part stands at a place. That `parts` names those parts, and with a seat that passes on: tests over every order of a small pool, and the evaluator |
| More draws: the chance over several groups is at most the sum of theirs | Lean |
| The table of PC §12.1 | compared with the function, in a test (`rust/private/draw/tests/draw.rs`) |
| **What is shown before sealing has the mode, who can read, the shape, the risk at 1, 5 and 20%, the leaks by name and the price, and the number is this function's** (**before value** of `split`) | the page's `means`, with `noHiddenTerms` and `SameEffect` of `@chronolog/ui`: the command carries the `runs` that was read, so a changed one is refused |
| "Nobody can read this" is never said; it says "unless 11 of these 21 work together" | the sentence follows from `readers` (§5.1), so it can't promise more than the field gives |
| The terminal says the same | both print the sentence of one function |

---

## 6. What to improve in the proof system itself

### 6.1 Succinct proofs in place of re-running: yes for disputes, not as a rule

From [WASM_NATIVE_PROOFS.md](WASM_NATIVE_PROOFS.md), [WASM_NATIVE_JOBS.md](WASM_NATIVE_JOBS.md), [WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md) and [WASM_NATIVE_NEXT.md](WASM_NATIVE_NEXT.md):

| | Measured or reckoned there |
|---|---|
| 31,674 fuel, hiding | 0.66 s, 1.12 MB, checked in 0.16 s natively |
| 590,983 fuel, hiding | 1.8 s, 1.24 MB, 1.4 GB (about 1.9 times longer since sizes are hidden) |
| 1 million, 100 million, 1 billion fuel on a laptop | 6 s, 10 minutes, 1.5 hours (*reckoned*) |
| `python3 -c 'print(1+1)'`, 89 million steps | 1,255 s, 22 GB, folded to 0.74 MB |
| checking a folded proof as WebAssembly | 0.30 to 0.38 s, 74 MB |
| encrypting one BGV vote | no proof at all on a laptop: 256 shards |

Re-running 2% of runs costs 2% of a run. Proving each costs a thousand times the run or more. So:

| Mode | Ordinary check | In a dispute |
|---|---|---|
| `keyed` | anybody re-runs; inputs are public | the log or checkers. **No proof:** one BGV encryption is out of reach already |
| `trusted`, public input | re-run | a proof from either side |
| `trusted`, **private input** | none, or a second server that the owner named | **the executor proves its own run, hidden.** The question's hash stands in the request, and the proof opens the answer alone. So nobody else sees the plaintext. This is the gain, once the word below has grown |
| `split` | inside the protocol | no proof: nobody has all of the input |

- **Long runs by slices.** A claim has the root over the states of its slices, and a challenger names one. `chronolog_zk_verify_slice_chain` checks chains, and `Claims.false_claim` says that a false claim has a slice that can't be shown. A slice of 1 million fuel is 6 s of proving and little money. Finding the slice needs the input; with a private one only the owner can name it, which is right.
- **The word for contracts has to grow.** `state.zk_verify` (`verifyHandedWasiProcessProofSync`) takes whole runs of one module of up to 1 MB, which started, read and took nothing (`grants`, `reads` and `given` are empty), and whose output is **open**. It hands back no question. A verdict needs four things more: the question's hash, held against the request; the output by its hash alone, so that a private answer stays private; a run that ended without an exit; and a slice of a chain. Until the last two are there, `proven` is for small plain programs only, and OS commands that use files end in `claimed`.
- **A class of runs without proof.** Above the size that an executor can prove within the deadline, a dispute ends in `claimed`. The ask says so, and the sentence that people read does too.
- **It rests on something not reviewed.** Aimed at 100 bits, and no outsider has looked. An error found in it is worth money from the day on which it decides bonds. So until the review: a limit on the money that one verdict can move, and a proof against a unanimous quorum of checkers stops the payout and decides nothing.
- **Not needed now:** proofs of runs that read other proofs (the gap that [HIDDEN_CODE.md](HIDDEN_CODE.md) names). The question's hash and one proof are enough for §5.3.

### 6.2 The same tool in Chronolog: yes, first of all

`scripts/contracts.sh prove` becomes one tool that both repositories call, with the pins of Charon and Aeneas and the same refusals. Chronolog needs it for `grants` anyway. Phase 1 can't have its proofs without it.

### 6.3 Chances proved in Lean: yes

A small library of counting: groups without repetition, tails, a union over tries, and "a random check misses one in so many". It serves the draw, dealings, spot checks, matching, and Spec 10's votes, where `lucky_draws` and `bad_group_draws` move over. No measure theory: everything here is a finite count, so a statement stays readable: "at most so many of so many".

### 6.4 Translation validation for circuits: no, if the interpreter can be proved

It would be a second checker to trust and run for every program. §5.10 has one theorem for all. It stays the way back if Aeneas can't take the generic interpreter.

### 6.5 Information-flow typing: no, as something trusted

A circuit without the secret is the stronger statement and comes for free. As a help in the editor it may come later. Secrets inside *our own* Rust are kept apart by types (a sealed input has no `Debug`, no `Clone`, and one way out), which is a habit and no proof.

### 6.6 Checks and claims as evidence: yes, in one form

- **An execution claim names the run:** question hash, answer hash, mode. [RUN_STATEMENT.md](RUN_STATEMENT.md) has both halves; only processes have names so far, and derivations that are no process get one with this.
- **`chronolog run check` gives what it found in the same form,** signed if somebody wants it on the log: `executed` by whom, or `proven`. *Incomplete* is no verdict and can't be posted as one.
- **A claim never becomes `executed` by being repeated.** Lean over the function that says what a reader may take it for.
- **Proof checks as derivations:** a contract's Lean proofs could be exported and checked by the kernels that run as WebAssembly (`lean-program.wasm`, nanoda), as pages' are. Ledger members would then need to trust no one's `check:all`. *To be measured first:* these proofs rest on Mathlib, and the size of such an export isn't known. Not before phase 4.

### 6.7 Smaller things

- **`verify:formal` remembers what passed,** by `passed.ts` and its rules. With a prover in both places nobody will wait for all of it otherwise.
- **The chips of wasm-native against their instructions.** [WASM_NATIVE_SECURITY.md](WASM_NATIVE_SECURITY.md) names it as the next machine check. Once verdicts cost bonds it is due: whole-number operations, memory and control first, in Lean, without floats.
- **Every guard has a mutant.** The models do this. The property suites for claims and sealing are to do it too: the guard taken out by a flag in the test build, and the suite must fail.

### 6.8 Fewer provers

| Tool | After this work |
|---|---|
| Lean, with Aeneas | the one prover, in both repositories |
| TLA: TLC and TLA-ts | stay. A new `.tla` runs in both; what runs real code is `.tla.ts` |
| Dafny | nothing new; `quorum.ts` and `sums.ts` move to Lean or to Rust when they are next touched. Once `bears` and `enough` are called from Rust by all, one of four files is gone |
| ProVerif | two more files. Lean can't say "what an attacker on the network can work out" at a tenth of that effort |
| Tamarin | nothing new. `group_lockbox.spthy` is the only file. If ProVerif can state its four lemmas, Tamarin goes |
| Rattle | for submitted programs under a law, as now. No part of this system is written in it |
| **Looked at and left out** | EasyCrypt, CryptoVerif (reductions for our two own compositions: outside review does more for less); Coq's CT-Wasm; Cryptol and SAW; a second proof system for lattice relations |

---

## 7. What can't be proved here

| | So |
|---|---|
| That `t + 1` executors, or `f + 1` keyholders, don't work together | the page names the number and the assumed share |
| The share of dishonest people in the pool | nobody knows it. Show 1, 5 and 20%, never one number alone |
| That anything was erased; that somebody's hosting declaration is true; that a seat isn't rented | said in the sentence for long-lived secrets |
| That draws are independent of who colludes. Friends join together | the risk is a count over the pool, right for *any* fixed set of bad people, but only if the seed is fair |
| That a server named for `trusted` keeps quiet | never called private |
| MP-SPDZ, OpenFHE or Poulpy, their compilers, and side channels of a host | pinned versions, comparisons, a process of its own |
| ML-KEM, ML-DSA, RLWE, hash functions | assumed, by name, in the theorem or beside it |
| Anonymity by times, sizes, crowd and habit | measured, and a warning. No theorem speaks of it |
| That somebody checks, challenges, fires or answers | paid. Every liveness statement says "if one honest one is there" |
| Charon, Aeneas, rustc, LLVM, and that the Lean statement is the right one | trusted. Two people read each main statement, one of whom didn't write it |
| Our own compositions as *cryptography* (PC §14) | outside review. The proofs here make that review smaller: it need not look for arithmetic faults |

---

## 8. Order of work, and what has to stand before value

"Value" means other people's money, or data of which somebody was told that it is private. Tests with one's own are free at any time.

| Phase | Build in this order | **Gate before it carries value** | May follow |
|---|---|---|---|
| **0** (now, before code of phase 1) | the corrections of §3 in PC; the prove tool in Chronolog (§6.2); crate `runs` with its laws; model `RunClaims` | F1, F5, F7, F9 settled | |
| **1** trusted runs, checks, bonds, relay | base of the contract with its laws; question for content; names of runs in claims; `run_input.pv`; `relay.pv`; the sentence from `readers` | conservation, paid once, locks over open claims, silence never pays; `no_weaker`; `run_input.pv`; `relay.pv` before "anonymous" is said anywhere | `proven` verdicts, with a limit on money until wasm-native has been reviewed |
| **2** standing tasks | limits of `grants`; model `Firing`; slices in claims | never more than total and period; no wider power; one act for a due time | receipts and TOPLOC rates |
| **3** `split` among three named | counting library; masking and dealing for three; engine made to lie; `GroupLife` for three | three parts hide; nothing opens before the checks; no weaker redo; the sentence names the three. Hidden funding has its own gate (ledger Spec 28 §6.6) | |
| **4** drawn groups | **F3 first**; `drawn`; `risk`; `shares` with resharing; `GroupLife` whole | risk never too low; `t` shares say nothing, also over resharings; check of a dealing; limit on redos; outside review of §6.4 of PC. *On by default only then* | proof checks as derivations |
| **5** keyed matching | `bounds` split out; counting of answers; B's row of counts | it decrypts; the limit by guessing; no more than `r` answers; outside review of the extraction | task keys |
| **6** one source for every mode | ten instructions through Aeneas; then all whole-number operations; gadgets; comparison with MP-SPDZ | the theorem of §5.10 for every instruction that the compiler takes. One without a lemma is refused, not tried | repeated loops; static check in the editor |
| **7, 8** | bit-exact evaluation in three engines; one tolerance for all (built) | the library's failure chance, stated; wasm-native reviewed | |

**First pieces, which wait for nothing:** `runs::no_weaker`, `runs::risk` with its counting, and the question for content in `dispute`. Each is under 200 lines of Rust by the look of its neighbours, and each fixes a fault of §3 or a number that people will read.

**Each phase ends with the same four things:** its row in the table of theorems (what, which file, over which source); the mutants that must fail; what it assumes, in the words that the page uses; and, where something was replaced, the old theorem beside the new one.

---

## 9. For the owner

1. **Shamir over a Galois ring, or over a prime field with ranges** (F3). The first keeps "equal bit for bit" and costs traffic. The second is what ATLAS has and refuses programs that wrap. I would take the ring and measure it first.
2. **How much money one `proven` verdict may move** before wasm-native was reviewed from outside.
3. **Whether the ledger may take the crate `runs` word for word,** as it does the state tree's (§4).
4. **Whether a floor may list several shapes at once** ("21 drawn, or my own server"), so that nobody is asked at each change. I propose yes.
5. **Who reviews from outside, and when.** The list is PC §14, less what §5 proves, plus wasm-native.

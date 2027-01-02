# Private computing, phases 2 to 4: what to build, and who builds which part

Status: plan, 1 January 2027. Parts of it are built; [PRIVATE_COMPUTE_STATUS.md](PRIVATE_COMPUTE_STATUS.md) lists which. §5 and §6.6 say how the sessions, the program `groups` and prepared secrets were built. No cryptographer has seen any of it. It makes rows 2, 3 and 4 of [PRIVATE_COMPUTE.md](PRIVATE_COMPUTE.md) ("PC") §15 concrete, on top of [phase 1](PRIVATE_COMPUTE_PHASE1.md) ("P1") and by the rules of [PRIVATE_COMPUTE_PROOFS.md](PRIVATE_COMPUTE_PROOFS.md) ("PP"). Where PC differs in detail, this decides.

Marks: **[ours]** is a composition of our own that needs outside review before value rests on it. **[calc]** was calculated for this text and not measured. **[lit]** is from the literature. What is said of existing code was read in the code. Papers on eprint.iacr.org could not be opened from here, so what is said of those is from their abstracts and from other papers, and is marked **[abstract]**.

---

## 1. In short

- **The engine is our own, in Rust, as one module that runs natively, in Node, in browsers and on phones.** MP-SPDZ stays as the reference that our tests compare with, and is never shipped (§2).
- **Two sharings, one engine.** Three named seats: replicated shares over `Z_2^64` and bits. Drawn groups: Shamir over the Galois ring `GR(2^64, 5)`, whose remainder mod 2 is the field of 32 elements, so words and bits are one code. Both count exactly as Wasm does. That settles F3 of PP.
- **A group computes with exactly `2t + 1` seats.** More would give a cheater redundant answers to compare, which is how four published protocols were broken in 2026 (§2.4). Further seats stand by.
- **Comparisons are the price of drawn groups.** One 64-bit word taken apart into bits costs each seat about 55 B among three named seats and about 8 KB among 31 drawn ones **[calc]**. Multiplying is cheap in both.
- **The design's risk numbers were too low.** Liars are always awake and honest phones are not. With a third of the honest awake, 5% dishonest among the enrolled is 15% of those drawn from (§6.2).
- **Default drawn group: 31 seats, 14 needed to read, 27 to compute, 4 may be away.** PC's 21 seats with all 21 online can compute only a third of the time at 95% uptime.
- **A private run need not wait for the next draw.** Somebody's own data goes at once to a group drawn by this hour's seed. Waiting for the next seed is needed only where others rely on the result or add data of their own (§6.3).
- **A group's decision reaches the log as 32-byte secrets that the owner prepared,** and not as 14 signatures (§5.6) **[ours]**.
- **Nothing is called anonymous before hidden coins and names exist and were reviewed.** Names are built in Chronolog, for executors and for whoever asks without paying (§5.7); coins are the ledger's. Neither was reviewed from outside, and the gate stands.

**Can start now:** Z1, Z2, 2A, 2F (measuring), 3A, 3B, 3G, 3S, 4A (§7).

---

## 2. Decision: which engine computes on shares

### 2.1 What there is today

Read on 1 January 2027 in the projects' repositories, release notes and documentation, and in a survey of 33 frameworks of December 2026 ([arXiv 2612.01541](https://arxiv.org/pdf/2612.01541)).

| | Licence | Three seats, one may cheat | 21 to 31 seats, up to half may cheat | Names a cheater | Browser, phone | Post-quantum | Programs |
|---|---|---|---|---|---|---|---|
| **[MP-SPDZ](https://github.com/data61/MP-SPDZ)** 0.4.4 (Oct 2026), C++ | BSD-3-Clause, CSIRO | yes: Rep3, PS, SY, over `Z_2^k` and bits | **only over a prime field** (`malicious-shamir`, `sy-shamir`). Its **ATLAS is semi-honest**. Nothing over `Z_2^k` beyond 4 seats | no | neither is documented. Needs GMP, libsodium, OpenSSL, Boost, a pair of TCP connections for each two seats | shares yes; its channels are TLS with certificates made by `setup-ssl.sh`, and its documentation speaks of no post-quantum option | Python-like `.mpc`, compiled to bytecode of its own |
| **[Polytune](https://github.com/sine-fdn/polytune)** 0.2 alpha, Rust | MIT | yes, and even if all others cheat | in principle; every seat garbles for every other | no | **browser example** | **no**: `curve25519-dalek` in its oblivious transfer | Garble, bits only |
| **[SecretFlow-SPU](https://github.com/secretflow/spu)** | Apache-2.0 | semi-honest | no | no | no | – | Python (XLA) |
| **[co-snarks `mpc-core`](https://github.com/TaceoLabs/co-snarks)**, Rust | Apache-2.0 | for proofs about hidden witnesses; fields of elliptic curves | Shamir, for the same | not stated | – | its proof systems aren't | Circom, Noir |
| **[IPA](https://github.com/private-attribution/ipa)**, Rust | MIT | yes, for one query | no | no | no | – | none; last change Feb 2026 |
| **[JIFF](https://github.com/multiparty/jiff)**, **[MPyC](https://github.com/lschoe/mpyc)** | MIT | semi-honest (MPyC; JIFF mainly) | Shamir over a field, semi-honest | no | JIFF yes | – | JavaScript, Python |
| HoneyBadgerMPC | GPL-3.0 | – | `t < n/3` | – | no | – | untouched since 2021 |

CrypTen is archived. No maintained framework has what phase 4 needs: many seats, cheating caught, whole numbers mod `2^64`, a cheater's pair named, and seats in a browser.

### 2.2 Against MP-SPDZ as what runs

1. **It lacks the protocol.** For drawn groups it has prime fields only. There each Wasm word needs a proved range, and every product that wraps costs a conversion to bits.
2. **It lacks identification.** An abort that names nobody lets one of 31 stop every run for ever.
3. **It doesn't reach the seats.** Executing on by default means phones and tabs. It would have to be ported to Wasm, its network replaced, and then it is ours to keep.
4. **Nothing can be proved of it,** and its record shows that this matters. The release notes of July and October 2026 alone list seven security fixes, among them "insufficient checks in Rep4" and "earlier checking in malicious replicated secret sharing". That isn't sloppiness: it has over 40 protocols, and we need two.

### 2.3 For our own, and what it costs

- **Small.** Two sharings, five protocols (§5.3), no oblivious transfer, no garbling, no lattice encryption, no floats, no network code inside. By the look of `rust/he` some 5,000 lines **[est.]**.
- **Portable.** One Rust crate without `std`, compiled as the others are, with the same module everywhere.
- **Provable** where errors hide: that a gate's shares stand for the right word, that a cheater's every message amounts to a number added to a result, that the check finds it with a counted chance (Lean over the Rust, §8).
- **The price:** it is our own cryptographic code. The *protocols* are published; the *combination over our ring*, and naming a pair in it, are **[ours]**. So phase 3 has a gate of outside review, and until then it runs for its owner's own data and says so.

**MP-SPDZ remains useful in three ways:** it runs the same circuits on the same public inputs in our checks (package 3G), it gives the speed that ours is measured against, and it is a second opinion on gadgets. Its BSD licence allows all that, and none of it is distributed.

### 2.4 Three rules for the engine, learnt from others' faults

- **No redundancy in flight.** Brüggemann and Schneider ([EUROCRYPT 2026](https://encrypto.de/papers/BS26.pdf)) broke Trident, Fantastic Four (also in MP-SPDZ) and Quad. The cheater gives one honest seat a wrong message. Later that seat and another honest one send the cheater two different answers that should be equal, and the difference shows a secret wire. With exactly `2t + 1` seats, any `t + 1` honest ones, each honest seat's shares fit *some* value, and nobody is ever sent the same thing twice. So: three for `t = 1`, and never more than `2t + 1` sending in a group.
- **A check answers with one bit for the whole segment.** Never which part of it failed, until the identification of §6.5, which works on masked values alone.
- **No protocol whose abort can depend on a secret:** no garbled circuits, no oblivious transfer. This also excludes dishonest-majority groups until phase 8 opens the question again (the ["Off-Key" attack](https://eprint.iacr.org/2026/2533) on that family is of 2026 **[abstract]**).

### 2.5 Patents to have looked at

[US 11,050,762](https://patents.google.com/patent/US11050762) (Bar-Ilan University and NEC; listed as active until September 2039) claims naming a malicious party by comparing share values with agreed ones and replaying the protocol from them. [US 11,818,255](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/11818255) has the title "Batch-wise verification of multiparty computations"; its claims were not read. Detection with abort for three seats does not name anybody. Naming does (§6.5). **A patent lawyer reads both before phase 4 is released.** The same question would stand with any engine that names cheaters.

---

## 3. What the design said that doesn't hold

Corrected in PC as well, except where a row says otherwise. F-numbers are PP's §3.

| PC | What is so | What follows here |
|---|---|---|
| §5.1, §15: MP-SPDZ's `sy-rep-ring`, later ATLAS "with abort" | §2 above. ATLAS there is semi-honest | own engine |
| §6.1: Shamir for 21 over 64-bit numbers (F3) | even numbers have no inverse | `GR(2^k, 5)`, good for 31 seats |
| §6.4: one random combination catches a bad dealing (F4) | not in `Z_2^64` | 64 combinations with coefficients 0 and 1. That needs additions only, holds in any ring, and also shows that each secret is a word and no other ring element (§6.4) |
| §6.4: an input of 100 KB to 21 is 2.1 MB | a word of 8 B is 40 B in the ring, and `t` of the shares can be seeds | `(n − t) · 5 · x`: 9 MB for 31 seats **[calc]**. Typical inputs are a few KB |
| §6.1: 21 seats, `t = 10`; the table by share of dishonest | §6.2: nobody may be away, and the awake are worse than the enrolled | 31, `c = 13`, `d = 4`; risk reckoned over enrolled and awake |
| §6.2: the seed of the period *after* the request | an hour's wait before every private run | needed only if others rely on it (§6.3) |
| §6.2, §6.3: two different caps for a provider (F8) | | `⌊(k − 1)/2⌋` seats, one function |
| §6.5: at most `t` redos (F2) | replacements may be dishonest too | `redos` is a number in the request, 2 by default |
| §6.6: Shamir goes on with any `t + 1` (F6) | that keeps a secret; computing needs `2t + 1` | |
| §7.4: top 10 of 10,000 in `split` takes "seconds" | 10,000 comparisons of 32-bit numbers send about 20 MB for each of 31 seats **[calc]**, and a few round trips for each of 14 rounds | fine on a home connection, not on a phone. Linear part `keyed` (phase 5), or three named seats |
| §9.2: in `trusted` any executor may fire a task | only those to whom the input was sealed can run it | the named one, then its standbys in order |
| §9.4: hourly roots, and content fetched only when challenged (F9) | then it can be kept back | the hour's file is declared content, so the log takes the root only when the file is there |
| §7.5: "the group opens the outputs to the ledger" | 14 signatures are 50 KB for each act | prepared secrets (§5.6) |
| §13.7: one-use keys and sealed refunds in phase 2 | without hidden coins the payment beside them names the payer | the fields come with the coins, in phase 3 |
| §6.7: phones execute by default | iOS suspends apps soon after they leave the screen, and a tab works while it is open | phones take seats while the app is open, in short runs. Long roles go to machines that stay on |
| §3.2, §8.5: one ledger contract over all requests | a job, a task and a group end in different ways, and each has its own laws | three contracts over the same proved bases. Whether they become one is decided when all three stand |

---

## 4. Phase 2: standing tasks

**What a user gets:** `chronolog every 1h ./watch.wasm --in portfolio.bin --on <server> --standby <server2> --may-pay <account> --at-most 50/day`. It runs while they are away, acts within its limits, is paid, and is checked. Mode `trusted`; the same record carries `split` from phase 3 on.

### 4.1 The record: `chronolog-task/v1`

Canonical JSON, exactly these fields. Hashing, hex and refs as in P1 §3.

```text
{ format,
  work:    ref           P1's work, public or sealed. Its record is that of a run without the slot's part (§4.3)
  base:    64 hex        the run id of that record, or its commitment if sealed
  sealed:  boolean
  maxFuel: integer       for each firing
  runs:    { mode: 'trusted', executor: 64 hex, standby: [64 hex] }          at most 3 standbys, in their order
         | the split form of §5.1
  when:    { every: ms, first: ms }                                          every ≥ 60,000
         | { row: { log, domain, path }, atMost: n, per: ms }                whenever that row has changed
  reads:   [ { log, domain, path } ]                                         at most 16 rows of other domains or logs
  fetch:   [ name ]                                                          requests to outside that the program may make (docs/PROC_HTTP.md)
  carry:   boolean       the output's file `carry` is the next slot's input
  untilMs: integer       at most a year ahead
  graceMs: integer       when the next one steps in. At least 60,000
  act:     null | { most: 0..65536, waitMs, lateMs } }
```

| Value | Is |
|---|---|
| task id | `sha256('chronolog-task/v1' ‖ 0 ‖ canonicalJson(task without format))` |
| draft id | the same under `'chronolog-task-draft/v1'` without `work`: what the boxes are bound to |
| `K` | 32 random bytes, one for the task. Sealed to the executor and each standby as P1's `wrap`, with `aad = draft id ‖ seat number` |
| input key | `HKDF(K, '', 'chronolog-task-work/v1', 32)`, in the place of P1 §3.3's |
| slot key `K_n` | `HKDF(K, '', 'chronolog-task-slot/v1' ‖ u64be(n), 32)`. **From here on it is P1's `key`**: salt, output key and the 40 bytes follow from it as P1 §3 says |

So a dispute over slot `n` opens the input key and `K_n`, and no other slot's output. Whoever gets the input can of course run other slots whose rows they can read; the command says so.

**Who can read** is the executor and every standby. A device compares that with the person's floor for this data as PP §5.1 has it.

### 4.2 Slots

- `every`: slot `n` is due at `first + n · every`. Times are whole milliseconds; `due(task, n)` refuses anything after `untilMs`.
- `row`: slot `n` is the `n`-th finished state of the row's domain in which its value differs from the one before, at most `atMost` in each `per`. Who decides is the sequence of signed states, and nobody's impression.
- **What a slot reads is fixed:** the rows of `reads` in the last state of each domain that is final with a time `≤ due`. So two honest executors read the same, and a wrong row is a wrong answer. Each is shown as [SHOWN.md](SHOWN.md) §2 has it.
- **Requests to outside** are no facts anybody can repeat. Their receipts become part of the slot's record, so the run can be repeated *given* them. That they are true is the executor's word, and the basis of the result says `claimed`.

### 4.3 The run of a slot, and its leaf

`recordOf(base record, n, due, rows, receipts, carry)` is a pure function that adds one input `slot` with these five to the base record. Its run id, output, 40 bytes: as P1.

```text
fresh = sha256('chronolog-task-fresh/v1' ‖ 0 ‖ canonicalJson({ rows: [[state root, path, value hash]], receipts: [ref], carry: hash or null }))
leaf  = sha256('chronolog-task-leaf/v1' ‖ 0 ‖ salt_n ‖ task id ‖ u64be(n) ‖ fresh ‖ result 32 ‖ units 8 ‖ sha256(output blob) ‖ act 32)
```

`act` is the hash of §4.5's act, or 32 zeros. `salt_n` is P1's salt from `K_n`: without it a leaf says nothing, not even whose it is.

### 4.4 The beat

Each executor writes one entry in each period of `beatMs` (an hour by default, 5 minutes at least, its own offer) in which it had something due:

```text
beat { period, count, root, file: ref }          root over the leaves in ascending order, by the tree of rust/core/tree
file = 'chronolog-task-beat/v1' ‖ 0 ‖ count ‖ leaves ‖ the sealed outputs, each padded to the next power of two from 256 B
```

- **The entry declares `file`.** So no root counts whose outputs are not to be had (F9), and the owner finds their output by working out its leaf.
- An output equal to the slot before it is left out, and the leaf still names it. A run that does nothing costs 32 bytes in a file, and nothing on the log.
- **Who steps in:** a task's slot belongs to seat 0 of `executor, standby…` until `due + graceMs`, to seat `j` from `due + j · graceMs`. Seat `j` runs if no earlier seat's beat for that period is there by then. Two that both ran harm nobody: a slot is paid once, to the first in the order whose beat has it, and acted on once.
- The default shows a failure after up to an hour and the grace. Who needs it faster takes an executor with a shorter beat.

### 4.5 Acting

An entry `act { task, n, what, opening }`. `what` is one of:

- **pay from money set aside** for this task: `{ to, amount }`, to those that the task names, within `total` and `perPeriod`. Works without anything new in accounts;
- **use a power** of the owner's that was given to the task (docs/POWERS.md): any word of any program that the power allows. After powers have landed.

| Rule | |
|---|---|
| once | the row's key is `(task, n)`. A second act for a slot is refused |
| in time | between `due` and `due + act.lateMs`, by `ctx.before` |
| `opening` | the leaf's parts, so that the act and the claimed output belong together. It may come before the beat. A beat without that leaf makes the act a fault |
| `waitMs` | 0: counts at once, bounded by its limits and the executor's bond. More: stands as announced, and the owner or a checker can stop it meanwhile. The command asks, and proposes 0 if the limit for a period is at most the bond, else an hour |

### 4.6 Paid: the contract `tasks`

A contract of its own in the ledger, with the bases `compute_sla` and `dispute` as they are after package E. Its `checkers`, windows and rates are its opening's, as in P1 §6. Codes as P1 §6.

| Operation | Who | Input | Does |
|---|---|---|---|
| `offer`, `withdraw` | executor | as P1, and `beatMs`, `leastPrice` for 10^9 units, `leastEach` for a slot | as P1 |
| `begin` | owner | `{ task, seats, priceUnits, priceEach, perPeriod, escrow, aside }` | takes `escrow` (for work) and `aside` (for acts); locks for each seat `bond_required(perPeriod, effective_bond_bps)` |
| `take` | each seat | `{ task }`, within `takeMs` | until then nothing is locked for that seat; one that doesn't is passed over |
| `top_up`, `end` | owner | | `end`: no slot after now; rest goes back after the last bill's window |
| `beat` | executor | §4.4 | keeps root and count for `keepMs` |
| `bill` | executor | `{ period, lines: [{ task, done, units }] }`, at most 256 lines | one for each executor and period of pay (a week); for each line locks what it claims, at most `perPeriod` |
| `question` | owner, standby, or a checker | `{ task, n, bond }` | asks for slot `n` of a billed period |
| `answer` | the billed executor | `{ leaf's parts, path to the beat's root }` | settles whether it was *done*. Whether it is *right* is the checkers' note `result/<base64 of the leaf>`, as in P1 |
| `act` | a seat | §4.5 | pays from `aside` |
| `settle` | anybody | `{ executor, period }` | P1's table for each line, with the bill in the place of the claim |

- **Unanswered question: that period's whole line is lost,** with the lock for it. So is a leaf that the checkers found wrong. A `done` above the number of slots due is refused at once.
- **The bond is for each open bill line** and not one for all (F1): it is locked anew for each period, and `settle` frees it.
- **Spot checks.** In `trusted` only the seats and the owner can check, since checking is reading. A standby runs a slot of the executor's again with the chance `check`, by a coin of its own after the beat is final, and is paid `priceEach` for each that it lists in its own bill as *checked*. If the owner's floor allows no standby, the owner's device checks when it is on.
- **What stays weak:** a standby that is the executor's friend. The page says "checked by <name>", never "checked".

**Laws (Lean):** `tasks_keep` (escrow, `aside`, locks and bonds add up over any order of steps); `act_once`, `act_within` (never above `total` or `perPeriod`, from the base `rights`, no limit of our own); `line_silent` (an unanswered question never pays); `line_honest`; `seat_order` (who is paid for a slot is one, and the same for all); `ends_come` (no money stuck).

### 4.7 Unpaid: the program `tasks` in Chronolog

A batch program in Rust like the `he` program, whose module is `@chronolog/derivations/tasks.wasm`, for one's own server and friends: `begin`, `beat`, `question`, `answer`, `act` (by a power only), `end`. It calls the same crate `standing` as the ledger's contract. Limits: 64 tasks for an owner, 1,024 in all, 256 beats kept for an executor.

### 4.8 Model calls and outside services

```text
chronolog-model-receipt/v1 { format, model: weights' sha256, tokenizer: sha256, quantised: text, prompt: hash, params, seed,
                             output: hash, tokens: integer, marks: ref }          open weights
chronolog-outside-receipt/v1 { format, url, request: hash, response: ref, atMs, signature: null | { key, ml-dsa-65 } }
```

- `marks` are TOPLOC's fingerprints of activations ([arXiv 2501.16007](https://arxiv.org/abs/2501.16007)): a checker with the same weights runs the prompt and the given output through once and compares. It also holds each token against what `seed` and the probabilities give, or a server could run the right model and write another text.
- **The verdict stays P1's:** whoever finds the receipt within the measured tolerance records the claim's own 40 bytes, otherwise their own or `ff`. So no contract changes. This gives back what P1 §6.1 counts as lost.
- **The tolerance is measured and written beside the result,** with the rate of false alarms for each pair of GPU kinds and each quantisation. No proof is claimed.
- A closed model's answer is its receipt and nothing more. Repeating it is a sample, judged by a person or a verifier that the task names.

---

## 5. Phase 3: split among three named executors

**What a user gets:** `chronolog run ./score.wasm --in prefs.bin --private --with a,b,c`, and the same for `every`. None of the three can read the input alone. Two of them together can, and the command says so, with their names.

**Built:** the sessions of §5.3 to §5.5 (`@chronolog/derivations/split`), the program `groups` (§6.6) and prepared secrets (§5.6). Sessions and program fit together: `packages/verify/src/groups-program-seats.test.ts` takes real seats through the program in a log, from the ask to the output, and `groups-program-drawn-seats.test.ts` beside it those of a drawn group (§6.6). Prepared secrets aren't joined to them yet, and there are no commands here: who posts a seat's entries is the caller. The engine, the program `groups` and the compiler of circuits come as modules in `@chronolog/derivations` (`./engine.wasm`, `./groups.wasm`, `./secret-compiler.wasm`).

### 5.1 The request

P1's `chronolog-run-request/v1` with another form of `runs`:

```text
runs: { mode: 'split', scheme: 'rep3-v1' | 'gr32-v1',
        group: { named: [3 ids] }                                              phase 3
             | { drawn: { n, c, d, class: 'short' | 'steady', when: 'now' | 'next' } }      phase 4 (§6)
        redos: 0..7,
        owners: [ id ],                 whose data it is. One: the asker
        opens: [ { name, to: 'reply' | 'log' | id } ] }                        which outputs come out, and to whom
sealed: false                           with three seats: the work is public
circuit: ref                            what the group computes (§5.2)
gives:  [ count ]                       how many of the circuit's inputs each of owners gives, in their order
reply:  base64 of 1,184 B               the asker's ML-KEM key for this request alone
```

- `circuit` must be what the pinned compiler makes of the work's `fn`. Each seat checks the derivation's claim, or compiles itself. The request names both, so a person is shown the *program*. The sessions check only that the file is the one the request names.
- The circuit file has no names for its outputs. They are matched with `opens` by order, and the counts must be equal.
- The id is the hash of the canonical JSON without `format`, and the entry `ask` brings these very bytes (`splitRequestText`). Sessions and program read the same form, `gives` with one number for each owner too.
- The sessions take `to: 'reply'` only, and of drawn groups (`gr32-v1`) those with one owner, who is the asker. Of named seats the program takes no other `to` either (`opens`), until a seat serves it. Of a drawn group it takes both, since §6.3 has rules for them.
- **Hashes of files are their names as content** (`putBlobDag`), for the circuit, the dealings and the outputs. An entry can declare them by no other.
- The public part (program, sizes, public inputs) is P1's work. **Hidden inputs are never in it.** They come as dealings (§5.4).
- `$builders` and the contract `compute` keep refusing this form. Split requests go to the program `groups` (§6.6), which phase 3 already needs for named groups.

### 5.2 What the engine is given

The compiler is the Wasm interpreter run over wires (PP §5.10) and is described in `SECRET_PROGRAMS.md` by its builder. **The engine needs only six kinds of gate,** each for words of `k = 1, 32, 64` bits:

| Gate | Means | Costs |
|---|---|---|
| `in` | the next word of an owner's dealing | – |
| `lin` | `c + Σ c_i · w_i mod 2^k`, `c` known | nothing |
| `dot` | `Σ x_i · y_i mod 2^k`, any length | one product, one round |
| `split` | a word into its `k` bits | §5.3 |
| `join` | `k` bits into a word | as `k` products of bit and word, one round |
| `out` | an output, by its place in the file's list | – |

- **`xor` is `lin` and `and` is `dot` for `k = 1`.** Comparing, shifting by a hidden amount, dividing and choosing are gadgets of these, made and proved by the compiler (PP §5.10). So the engine has no comparison, and a gadget is proved once for all engines.
- The file lists gates in layers: all gates of a layer depend on earlier ones only. Repeated bodies may be written once with a count, which the compiler plans as its second step; the engine reads both.
- **If `SECRET_PROGRAMS.md` chooses other names or finer gates, that document decides, and 3B adapts.** The engine must not need more than this table.
- `cost(circuit, scheme, n, t) → { bytes for each seat, rounds, products }` is a pure function. The page shows it, and the price follows from it.

### 5.3 The engine

A state machine without network, clock or random source of its own: `seat.step(messages in) → messages out`. Randomness comes in as a 32-byte seed from the device. Five protocols:

**(1) Linear gates** are local in both sharings.

**(2) Products.**

| | `rep3-v1` | `gr32-v1` |
|---|---|---|
| share of a word | two of three parts of `x = x_1 + x_2 + x_3 mod 2^k` | a value of a polynomial of degree `t` over `GR(2^k, 5) = Z_2^k[X]/(X^5 + X^2 + 1)`, at the seat's own point. The 31 points are those whose remainders mod 2 are the 31 numbers of `GF(32)` other than 0 |
| a product | Araki and others 2016: each seat sends one word; masks from seeds shared in pairs | Damgård–Nielsen 2007: each seat sends its share of `xy + r` to one seat, which opens it and sends the sum back. The seat that opens changes with each batch |
| each seat sends | `k` bits | `3 · 5k` bits **[calc]**: one element for making `r` ahead, with seeds in place of most shares, and two for opening |
| for 64-bit words; for a bit | 8 B; 1 bit | 120 B; 15 bits |

**(3) Random numbers ahead** (`gr32-v1`): pairs of sharings of one hidden `r`, of degrees `t` and `2t`, 14 from every 27 dealers; and random bits by a square root in the ring: take a hidden odd `a`, open `a²`, and `a` over the known root is `±1`. It works modulo `2^(k+2)`, so 64-bit words need 66-bit arithmetic there and nowhere else. **The same share, taken mod 2, is a share of the same bit for `k = 1`,** so no second kind of random bit is needed. All of this depends on no input, and a standing group makes it while its devices are idle.

**(4) Taking a word apart.** `rep3-v1`: each part is known to two seats, so it is shared as bits without a message, and two adders add the three. `gr32-v1`: open `x + r` for an `r` whose bits are shared, and subtract `r` bit by bit.

| Each seat sends, **[calc]** | `rep3-v1` | `gr32-v1`, `t = 13` |
|---|---|---|
| `split` of 64 bits | about 55 B | about 8 KB |
| `split` of 32 bits | about 30 B | about 2 KB |
| rounds | about 8 | about 8 |

**So the compiler should know the scheme's prices:** narrow words, and products before comparisons. A second way to make random bits that costs less is the first thing to look for once it is measured.

**(5) The check,** at the end of each segment of at most 2^20 products and before anything of it leaves the group: a random combination of all products, over `GR(2^k, 45)`, which contains the ring above, halved again and again to one product that is opened under a mask (after Goyal and Song 2020 and Boneh and others 2019 **[abstract]**; over our ring **[ours]**). The same combination covers every opened number. The answer is one bit. A wrong product gets through with a chance of about `2^-40` **[calc]**. Communication grows with the logarithm of the segment.

**What is fixed by the scheme's name:** ring, points, degree of the check, hash, order of messages. Another choice is another name.

**Between seats:** every message is sealed under a key of the two (ML-KEM-768 from both sides, as `pair-keys.ts` does), with request, attempt, layer and a count in the additional data. It can go over a link, a byte stream or through another seat. The engine does not rely on what carries it.

**After a crash** a session goes on from its disk. There is no snapshot of the engine, which can't be stored in the middle: on disk are the seed, what the pairs' keys need, and the others' messages of each round, sealed under a key that follows from the seat's secret key. A restart plays them to the engine again. A round is stored before the next one's messages are sent.

### 5.4 Dealing the inputs (`rep3-v1`): `chronolog-split-dealing/v1`

```text
'chronolog-split-dealing/v1' ‖ 0 ‖ draft id ‖ owner ‖ attempt ‖ words ‖ lanes of bits
  ‖ h_1 ‖ h_2 ‖ h_3                    h_i = sha256('chronolog-split-part/v1' ‖ 0 ‖ draft id ‖ i ‖ κ_i)
  ‖ three boxes: mlkemSealBase(seat's key, κ_i ‖ κ_{i+1}, info = 'chronolog-split-box/v1', aad = draft id ‖ owner ‖ attempt ‖ seat)
  ‖ body = x − x_1 − x_2, sealed with a key from κ_3            x_1, x_2 = the stream of κ_1, κ_2
```

- **No dealer can give two seats different parts:** both decrypt the same body under keys that fit the same hash. A seat whose box doesn't open goes no further (`unreadable`, which is also a reason of `fail` in §6.6). The proof of who is at fault, as in HOMOMORPHIC.md §5.4, is not built.
- Size: the input and about 3.7 KB. Declared content of each owner's entry `deal`, also where the asker is the only owner.
- `attempt` counts redos. **Each redo needs a new dealing with new keys.** So with one owner away, a redo waits for them unless they dealt ahead for it.

### 5.5 The run, and its end

```text
ask ─► every owner deals ─► seats: pair keys, layers, checks, names ─► done, done ─► give, give, give
             ▲                       └─► fail, gone, or time runs out ─► again ─┐
             └──────────────────────────────────────────────────────────────────┘ at most `redos` times
```

The steps are entries of the program `groups` (§6.6). Seats offer themselves beforehand; there is no `take`, and a seat that won't says `fail` with why.

1. **Nobody gives out anything before the try is done, and that is final in the log.** Two seats first agree on the hashes of the three sealed outputs. After that the try can't fail and there is no other; only then does each seat `give`. Were the parts given out after each seat's own check, a cheating seat could `fail` a try whose output is known, and the redo may run on other data: one request, two outputs.
2. **Outputs to `reply`:** each seat seals its shares to the asker's one-use key. No seat ever sees the output. **Any two of the three sealed outputs are enough**, so once two agreed nobody can keep the output back, and there is no need of a redo.
   - *With the shares alone that would be unsound.* Two seats have all three parts, but only one of them twice: of the two others each comes from one seat, and a liar could change it unseen.
   - So there is one more round, after the engine's check and before sealing. Each part `m` has a *name*, `H('chronolog-split-part/v1', context, m, blind_m, part m of all outputs)`. `blind_m` is 32 bytes that its two holders have from their pair key. Both tell it to the third seat, which lacks that part. This one goes on only if both say the same (`check` otherwise), and seals its two parts, their blinds and that name.
   - The asker takes two outputs if the part that both have has the same name in both, and each one's other part has the name that the other one was told.
   - *Why that is right:* at most one seat lies, so of any two outputs one is an honest seat's. Its two parts are right. Its name for the third was said alike by two seats, one of them honest. So what fits is right, as surely as nobody finds two texts with one SHA-256; that is the same certainty as for a dealing's parts. Two honest outputs always fit, and behind `done` stands an honest seat that heard of all three. Nothing of a part shows before, since whoever lacks it lacks the blind. A liar who tells a false name stops the run, as it can anyway, and knew that part already.
   - With all three there, the one that doesn't fit the two others lied, and is named to the asker. `specs/tla/GroupOpens.tla` has these rules, each with a mutant. With two liars nothing of it holds, as before.
3. **Outputs to the log:** §5.6. Not built.
4. **`done`:** a seat ends with the three hashes as it heard them, and writes `["done", request, try, [the three sealed outputs' hashes]]`. Two are enough whose `H('chronolog-split-done/v1', request, try, group, circuit, hashes)` is the same, since one of them is honest. A liar can tell each honest seat another hash of its own output. Then the two honest ones don't agree, and the liar decides whether the try is done with one of them or runs out of time. It gains nothing, since nothing was given out. What stands for the run, `H(…)`, is made of the hashes that were agreed on and of no seat's own.
5. **A try that fails:** one `fail` or `gone` ends it, since a dishonest seat can stop any run anyway. Nothing opens. `again` begins the next, with a new dealing and **the same three seats**, which `runs` fixes. Which one cheated three named seats can't tell, so a cheating seat can use up all redos. A seat is recorded as gone only if both others say so. Naming others is a new request, for which every owner deals again.
6. Nothing is ever redone in another mode, nor with fewer seats.

**In the sessions** `takeSplitSeat` ends with the hashes and never with an output. `giveSplitOutput` gives the sealed output and `H(…)` from the seat's disk, for the hashes that the caller read in the log's final state, and only if the one in the seat's own place is that of its output. So rule 1 holds as long as the caller reads them there. A seat that waited `waitMs` for another stops with `gone` and names whom it waited for. They may have waited for somebody else: it is not blame. `seatEntry` makes the entry of how a seat ended, and `reasonOf` gives the reason in an error: sessions and program have the same words for why. One whose own checks passed can still give, if the two others agreed on its output.

### 5.6 A decision that reaches the log: prepared secrets **[ours]**

A group's output can be opened to everybody. But the log has to know that it *is* the group's output, and ML-DSA signatures of `k` seats would be 50 KB for each act.

**Every owner of data prepares secrets, and the circuit hands out those that fit the result.** Built as the crate `rust/private/outcome`; neither the programs nor the sessions call it yet.

```text
j      = (slot − first) · attempts + attempt                    one index for each slot and attempt
for place b < B, value v ∈ {0, 1}:   T[j][b][v] = 32 random bytes
leaf_j = sha256('chronolog-outcome/v1' ‖ 0 ‖ draft id ‖ owner ‖ u64be(j) ‖ for each place sha256(T[j][b][0]), sha256(T[j][b][1]))
root   = the state tree's digest of the list of all leaves
```

- **The leaf has the draft id**, not the request id: the request is to contain the root. No form of request has a field for it yet.
- **Each run has an index of its own, a redo too**, and an honest seat takes no other. With the same secrets, whoever saw two runs could mix their words bit by bit into a third act.
- The `T` are further hidden inputs. The circuit says by one bit whether there is anything to do. For an act word of `B` bits its output is, for each place, the one secret that belongs to the bit (a choice between two words, cheap). If there is nothing to do, zeros come out.
- **`act { j, word, for each owner: secrets, the other hashes, the path to leaf_j }`** counts if they fit `leaf_j` under the root of *every* owner, and `j` was not used. Any one seat can post it, and no seat can change it. **The word begins with the slot's number** (32 bits), so an act that was held back is worth nothing later. Each bit takes 64 B, so a yes or no comes to about 2 KB and a 64-bit amount to about 6 KB, for each owner **[calc]**.
- **Each index once isn't enough**, since a slot has one for each attempt: whoever takes acts also keeps a row for each slot that acted.
- An owner publishes the names `sha256(T)` in a file of 64 B × places × slots × attempts.
- *Forging takes the secrets that were not opened:* more than `t` seats, or **the owner who made them**. So with one owner an act proves nothing against that owner. With several each has their own `T`, and all must fit, so no single owner can forge. Any owner can spoil an act by dealing other secrets than they named: that blocks, and forges nothing.
- Also for an output that nobody acts on but that others rely on.

### 5.7 Anonymous asking

**Gate: nothing of it is offered, or called anonymous or private, until ledger Spec 28 §6.6 is met to its last line, the review from outside included.**

**Built in Chronolog: names of executors, and asks that nobody pays for.** A domain whose config says `hidden` takes no account from anybody. Who stands or asks has a key that nobody saw before, and proves with `rust/zk-seat` (`lasting`: hash-based, BLAKE3 and FRI, nothing classical) that whoever has it is a person of this log. The log checks the proof before the program hears of it. `rust/private/groups-program/src/names.rs` says what a proof has to claim, `@chronolog/derivations/split` (`standClaim`, `askClaim`) says it to the device.

- **All proofs of a week claim the same.** Let in at `/`, and no agent, since one person may have many; there until the end of the season, four weeks long; in the log since before the beginning of a week that began a day ago or more. Whoever came later waits 1 to 8 days, since else the newest could be told apart. A claim of more or less is refused.
- **The mark of a name is one for each person in this domain, for good.** So each stands once, and whoever cheated is out for 30 days with any name. The price: all names of one person here can be seen to be one person's. In another log or domain the mark is another.
- **The mark of an ask is another each time.** Each person has eight for a day, and nobody sees that two belong together, or to somebody who stands.
- **A proof is for one entry** (the key that signs, and the hash of what it says), so nobody can take it out of the log and use it.
- **A name ends with its season,** unless the same person proves again that they are still in the log (`["prove"]`, in the last week). So whoever is put out of the log may be drawn for up to five weeks more. To end their name at once would show whose it was.
- **One way in a domain.** With accounts beside proofs each person could stand twice. A domain with `askers` named in its config takes asks from those alone, in the open.

**What a reader of the log learns.** A reader is anybody who has the log, an executor too. *Hidden* means: one of all who could have proved the same, if nothing in the last column gives it away.

| Step | It is hidden | Everybody sees | What can still give it away |
|---|---|---|---|
| The log's own list | nothing | who is in the log, since when, which devices, when they changed a secret | the crowd is this list, less agents and newcomers, and it can be counted |
| `stand` | which person | the name's key; the mark, the same for every name of this person here; class; declared provider; key for sealing; the time; which state of the log the proof is about | **the time**, if it comes just after they came online or began to take part; a **provider** that few have; a state of the log that few were given; the device's address at whoever passes the entry on |
| `there`, each hour | which person | in which hours this name was there, for as long as it stands | **hours that fit somebody's day, journeys or failures.** That adds up over months, over a change of name too, since the mark stays. An entry of one's own number alone shows its moment as well |
| `prove` | which person | that the person of this name is still in the log | who is put out of the log in a season, and whose name ends with it |
| `seed` | nothing | who posted it, by key | a name that posts seeds shows more hours of its own |
| `ask` | which person, and which other asks are theirs | a key for one use; program and circuit by hash; owners by key; sizes; shape and tolerance; `reply` key; the time | a **tolerance** of one's own, where the domain offers none for all ([PC §12.8](PRIVATE_COMPUTE.md)); **a program that few use**; a size that is rare; the same owner's key twice; the time; the address |
| `draw` | whose names were drawn | **which names were drawn**, their providers, who comes next, `n`, `c`, `d` | names that are linked by their mark are linked in all groups. The group is known while it computes, so it can be attacked and its members can find each other |
| `share` | the data | which owner's key, when, how large | the size |
| `halt`, `tell`, `word` | the data and the outputs; who the seats are | when each name answered, which one failed or was named, hashes of sealed outputs | times of answers show the speed of a device and its line |
| barred | which person | that the mark can't stand until then | – |
| `give` | the output | its size and time, and which name gave it | whoever fetches it just then |
| Messages among the seats (not in the log) | the data | the seats see each other's names; whoever carries them sees addresses, times and sizes | **an address seen with two names, or with an account, joins them.** Chronolog doesn't make the device use the relay |

**It isn't enough to be hidden if**

- **the crowd is small.** The crowd of a name is the admitted people without agents and newcomers, that of a drawn group those who stand. Below 100 nothing of this is called hidden, and below 1,000 the page warns. Chronolog shows `count` and the list, and the sentence is the app's to say;
- **the log's signers lie.** The list that a proof is about is the one they signed. If they sign a list for one device alone, with one person in it, the proof names that person. So a device proves only against a state that others have too, as its checkpoints say. Nobody else can do it;
- **two that say `hidden` run in one domain.** A mark is for the domain and not for the program, so a name in one would be known in the other. One `groups` in a domain;
- **somebody's membership ends before the season does.** They can't prove it, and say nothing that would show why.

**Against being targeted** this gives: who wants to buy, threaten or break into the executors of a run knows names and not people, and who wants to attack one person's runs doesn't see which they are. It doesn't help against those who are drawn and already know each other: they compare names among themselves, and the risk of that is §6.2's. Names for a group don't hide its members from each other.

**What it costs:** a proof is about 330 KB in the log and 1 to 2 s on a laptop, checked in about 8 ms. That is once a season for each name, and once for each ask. It stays in the entry and not in the state.

**Built and shown by:** `tests/names.rs` with each claim changed once; the season and the week in Lean (`proof/GroupNamesProof.lean`); `specs/tla/HiddenNames.tla` (each person once, a cheat stays out, names end, no proof serves twice) and `HiddenAsks.tla` (eight a day, nobody else's), each rule with a model that leaves it out and fails; `packages/verify/src/groups-program-hidden.test.ts` with real proofs on a log that checks them. **That a proof hides and that none is false** rests on `rust/zk-seat` and its assumptions, and **nobody from outside has looked at it**.

**Not built, and what it needs:**

1. **A device that does it by itself.** An app needs its own seat's number, record and place in the list to make a proof. `packages/peer-session` has them (`seatOf`, `unnamed` in `authority-tree.ts`) and gives them to nobody. One call there, `ownSeat()`, is missing.
2. **Paying without a name.** An ask that is paid needs the contract `hidden` (Spec 28 §6, Spec 13 §4): rows, `ready`, `pay`, `undo`, `gather` as they stand there. The word "this statement was shown" is the ledger's tested laws (C5) and comes before it.
3. **Asks from a purse.** In `compute`, `tasks` and `group_work` a buyer may be a *purse key* in place of an account:

```text
anon = { key: the purse's ML-DSA-65 key, class: 0..15, back: 32 B sealed name, reply: 1,184 B, root of the relay's day key }
```

   - `class` is a price class: whole powers of two of the asset's unit, fixed in the market's opening. The surplus goes to `back`, in the same step as the pay, whatever the end.
   - The ask, the payment and the signature are one entry. No account is in it. Entry, content and answer go through the relay (`packages/relay`), and **without the relay the device refuses**.
   - A paid ask needs no pass: the coin is what makes it scarce.
   - `back` is used once. A challenge bond comes from another purse, with a `back` of its own.
   - Sizes of work, dealing and output are padded to powers of two, always, also for those who ask by name. Otherwise the padding would mark the others.
4. **What a person is told:** an estimate of how many others asked for this class and program in the last week, rounded down. Below 1,000 a warning; below 100 the word anonymous isn't used (PC §13.4).

**What stays visible whatever we do** is PC §13.6. A standing task joins all its own runs, since it is one thing.

### 5.8 Paid: the contract `group_work`

| Operation | Who | Does |
|---|---|---|
| `offer`, `withdraw` | executor | as `compute` |
| `ask` | buyer or purse | `{ request, seats or 'drawn', price for each seat, escrow, deadlineMs }` |
| `done` | anybody | shows the leaf in the beats of `k` seats (2 of 3; `c + 1` of a drawn group) |
| `question` | the buyer | "no seat's output opens" or "the parts don't fit": each seat has to show its sealed output as content |
| `part` | `k` seats | names a pair in dispute (§6.5). Both are out of this run, unpaid, and each gets the mark `disputes + 1` |
| `settle` | anybody | pays each seat whose leaf agrees, the rest back |

- **No bond is lost for a dispute,** since one of the pair is honest. Somebody whose disputes name three *different* partners within `barMs` is barred: an honest seat gets there only by meeting three cheats.
- **Silence pays nobody,** and a run that failed pays nobody. So a cheat can cost the honest seats their work. That is the price of not knowing who it was; prices have to carry it.

---

## 6. Phase 4: drawn groups, on everybody's devices

### 6.1 Shape

`n = 2c + 1 + d`, `k = c + 1` to read, `2c + 1` compute. Spare seats take in what the others open and send nothing until a segment's check has passed and all agree on the hash of what was opened. Only then can one of them take the place of a seat that left.

| `n`, `c`, `d` | bad group at 5% | 10% | 20% | enough seats there, each up 90% | 95% of the time | |
|---|---|---|---|---|---|---|
| 21, 10, 0 (PC) | 1.1·10^-9 | 1.4·10^-6 | 9.7·10^-4 | 0.11 | 0.34 | stops all the time |
| 31, 12, 6 | 1.1·10^-9 | 3.6·10^-6 | 4.4·10^-3 | 0.97 | 0.999 | |
| **31, 13, 4** | **7.2·10^-11** | **5.0·10^-7** | **1.3·10^-3** | 0.81 | **0.98** | **proposed** |
| 31, 15, 0 | 2.2·10^-13 | 6.9·10^-9 | 8.8·10^-5 | 0.04 | 0.20 | only to *keep* a secret |
| 45, 20, 4 | 5.6·10^-16 | 3.4·10^-10 | 5.1·10^-5 | 0.53 | 0.93 | needs a ring of degree 6 |

**[calc]**, drawing with replacement, and where no provider is so large that its limit binds (§6.2). "Enough there" is for the whole run without a replacement; with one the run pauses and goes on. Groups above 31 need `GR(2^k, 6)`, at a fifth more traffic, and another scheme name. They are not built before somebody needs them.

### 6.2 The risk that is shown

**Dishonest devices are always awake.** So the group is drawn from `awake = bad + honest · uptime`, and it is `bad` of *those*. Ledger Spec 10 §5 and §6 reckon that way for voters, and PC did not.

`risk(n, k, awake, ⌈f · enrolled⌉)`, drawing different people, rounded up, for `f` = 1, 5 and 20% (PP §5.12). For 31 seats and 14 to read:

| Enrolled | Honest awake | 5% dishonest | 10% | 20% |
|---|---|---|---|---|
| 1,000 | 90% | 5.0·10^-11 | 8.5·10^-7 | 2.6·10^-3 |
| 1,000 | 50% | 6.6·10^-8 | 3.2·10^-4 | 0.11 |
| 1,000 | 30% | 1.9·10^-5 | 1.8·10^-2 | 0.59 |
| 10,000 | 30% | 5.2·10^-5 | 2.2·10^-2 | 0.58 |

**The limit for one provider can make it worse, so that table compares shapes and is not what a person is shown.** The seats that a large provider may not have go to those elsewhere, and the liars may all be elsewhere. 1,000 enrolled, 90% of the honest awake, and so much of who is awake at one provider, which then has its 6 seats:

| Of those awake | 5% dishonest | 10% | 20% |
|---|---|---|---|
| 0% at one | 5.0·10^-11 | 8.5·10^-7 | 2.6·10^-3 |
| 20% at one | 5.3·10^-11 | 1.4·10^-6 | 3.9·10^-3 |
| 50% at one | 1.2·10^-8 | 2.2·10^-4 | 0.18 |
| 80% at one | 1.2·10^-3 | 0.64 | 1 |

**What is shown before sealing is `risk_of(parts, k, bad)`,** for the group that was drawn:

- **Parts.** Each provider with more people there than it may have seats is a part of its own, and everybody else is one part. The draw never turns away anybody of that last part for their provider. It can't tell two people of one part apart, so each set of a part's people is as likely as any other to have that part's seats.
- **The worst spread.** Nobody knows where the dishonest are, so the figure is the highest over every way to spread `bad` of them over the parts. From 64 on they are reckoned with in heaps, and each part's heaps are rounded up. So the figure is never too low, and may be a little too high.
- **Replacements.** Each part counts `replaced` seats more: everybody taken or passed over in the queue of those left, for all groups of the hour, since they share it.
- **Tries** add up (`adds`). A person agrees to the highest sum that a run may come to. The device seals no try that would go above it, so the group has to be known before sealing, as it is with `now` and `next` (§6.3).

**So phones and machines are two pools** (§6.7), and a page shows the number of the pool that is used. At 20% dishonest and sleepy devices, drawing protects nobody, and no shape of 31 seats changes that.

### 6.3 Drawing

One function, `drawn`, in Rust; the program, the devices and the evaluator in Lean agree on it.

1. **Who stands.** An executor's name, which is a device of the log, says `stand` with its class, key, provider and the first number of a hash chain. It shows the row `m/accounts/<name>` of the log's authority, so a person stands once. **That is in the open: everybody sees which account an executor belongs to.** In a domain with `hidden` a key that nobody knows stands with a proof and its mark (§5.7), and the account is no longer there to see. Somebody who cheated alone can't stand for 30 days, with no device or name of theirs, also if they lay down before the others said so.
2. **Call.** Each name has a number for each hour and shows it to be counted. One entry holds up to 64 numbers and no signatures. **Anybody may bring numbers that others left out,** so nobody can keep somebody out. The first hour is three seeds after they stood. `steady` is whoever was there in 9 of the last 10 calls and has stood for a week. All who stand are asked, up to 1,024 of a class.
3. **The seed** is that of the log's validators (Spec 10 §6): `validators.draw` stands in the authority's state, and an entry shows its rows under `of: ['self', 'authority']` (SHOWN.md). Anybody posts it, and somebody has to each hour. **A seed counts only if it has numbers of its own hour,** that is if it follows the last one shown by an hour and `made` went up. Otherwise it follows from the one before, and everybody knows it in advance. So there are no drawn groups in a log whose members don't draw, and none where fewer than 16 validate: the ask is refused with `no_seed`, or the draw waits.
4. **Each request has a draw of its own,** not one of the hour's groups: everybody who was there, in the order of `H(H(seed ‖ request id) ‖ class ‖ name)`, goes through `drawn`. So groups share nobody's choice of a group, and there is no number of groups to agree on. One name may sit in several groups at a time.
5. **All that the draw goes by is there before the seed can be known.** Validators begin to show the numbers for the seed of hour `F` at `F − 1 h − 6 min`. Who is there for `F` is counted in the hour that ends `marginMs` before that, and a request takes the first seed whose call hadn't ended. A program sees dates and not what is final, so `marginMs` is the config's: longer than the log takes to close.

**`now` and `next`.**

- `now`: the seed of this hour. *Is that safe?* A dishonest asker could try ids until a group of friends comes out. It is their own data, so they give away nothing that is somebody else's.
- `next`: the first seed that counts after the request and its owners. Nobody chooses it: an hour with too few people, or with more risk than the domain allows, is passed over for good. **Required** as soon as `owners` has more than one, or an output goes to the log or to anybody but the asker. The program refuses `now` there. Dealings follow once the group is known, for two days at most.
- **Stopping good groups on purpose** is the attack left: whoever sits in many groups with one seat can make runs fail until they land in a bad one. That is why a failed run first replaces the pair in dispute and keeps the group, why `redos` is small, and why every redo adds its own group's figure to the risk that is shown (§6.2).

### 6.4 Dealing to a drawn group: `gr32-v1`

- Words go into the ring as they are, bits into `GF(32)`, so that 8 bits take 5 bytes. `t` of the shares are streams of seeds; for the other `n − t` the dealing has the full shares, each sealed to its seat with the `aad` of §5.4.
- **Checking a dealing.** The dealer adds 64 random words to what is dealt. After the dealing is final, the next closing's hash gives 64 rows of coefficients 0 and 1, and the group opens those 64 combinations, each with one of the added words on top. All must lie on one polynomial of degree `t`, and the secret must be a word (the other four coordinates 0). A wrong dealing passes one of them with chance at most 1/2, so all with `2^-64`. The chance over all tries of a dealer who waits for a good hash is `2^-64` for each try. Opened are 64 words, and nothing of the input is in them.
- For `now` with one owner the check may wait until the run has begun, since a dishonest dealer harms their own run alone.
- **As built** (`chronolog-group-dealing/v1`, `packages/derivations/src/split/drawn.ts`): one owner, who is the asker, and no check of the dealing, for the reason just given. So with several owners a session refuses. Each seat has a box with a key: for the first `t` it says their shares, for the others it opens theirs. Beside the inputs the asker deals **a random number for each output and each try, its pad** (§6.6), and a cover for each try (§6.5), and seals the key of all pads to `reply`. Bound to all of it are the draft, the owner and the names of the whole group. The ring is reckoned in `engine.wasm` alone.
- **Size for 31 seats, `t = 13`:** `18 · 5 · x`, and 36 KB. A portfolio of 20 positions is 50 KB, an input of 100 KB is 9 MB.

### 6.5 Naming a pair, and going on **[ours, after Goyal, Song and Zhu 2020 [abstract]]**

Only after a failed check, in the group itself:

1. Everybody is bound already: each seat signed, at each checkpoint, one hash over all that it sent and got (one ML-DSA signature for each segment, 3.3 KB).
2. The halving of §5.3 (5) has led to one product under a mask. Its parts contain no secret wire. Each seat opens what it dealt, sent and got *for that one combination*. Either a seat contradicts itself, and is named alone, or two seats say different things about one message between them, and the pair is named.
3. `k` seats sign the same verdict. Among them is an honest one, and an honest one signs only what it worked out. So **an honest pair is never named.** If fewer than `k` agree, the run fails without a name.
4. **Both are out.** Two spare seats take over from the last segment that passed; with no spare left, the next of the draw, with a fresh share from §6.6 (which needs `2c + 1` holders, so a group for one run gets nobody by it). The input need not be dealt again. Beyond `redos` the run fails and says why. (A seat keeps no snapshot that it could hand over, §5.3: how a spare catches up is still to be built.)
5. The random numbers of the failed segment are thrown away, and the group does the segment again with others.

**As built** it differs from these steps. A run that failed starts again from the asker's shares, with no restart from a segment. All `n` seats got shares at the dealing. So whoever stood by has what it takes, and **steps in without new shares**. This is a *try*: `redos + 1` of them have the same dealing. For each the asker adds 45 random words and 2,880 random bits to the inputs (the cover, without which a failure where the inputs come in names nobody), and a pad for each output of its own.

What happens then, in the log and by any seat alike (`naming.ts` of the sessions, with the judging in `rust/private/engine-life`):

1. **Halt.** Whoever stops says so with the number of rounds it had. Everybody else goes on only until it has as many, and halts too. The lowest number counts, so all speak of the same rounds.
2. **Tell.** Each that computed declares one file: what it sent, got and dealt for the one combination that failed, under the cover. If the seats failed in the round of the masked outputs, it is what each was shown there. If nobody lied in any of this, those who stood by add a line about their shares.
3. **Word.** Every seat works out the same from the same files, and what `c + 1` say counts:

| Word | When | Then |
|---|---|---|
| `cheat` | one contradicts more than `c` others, itself or what all saw, says what can't be read, or stopped without a reason | it is out, and its person stands for no group for 30 days |
| `pair` | one of two lied, and nobody can tell which | both are out of this request. Nobody is barred |
| `gone` | it doesn't halt or tell in time, more than `c` waited for it and heard nothing, or its shares don't fit the others', which the asker can have caused. Or it is one of three of which one held the run up (below) | out of this request |

4. The next try begins. Whoever is out still has a say: with `c + 1` voices `c` liars settle nothing, and the honest one of a pair is heard.

- **Why an honest seat does all that.** One that doesn't halt or tell is called `gone`. One that does stays, or at worst leaves with a liar and may stand again at once. No pay is tied to it yet (4G).
- **What a liar gets.** Each failure costs it its seat and at most one honest one, or two if it only held the run up. With `d` who stand by a group outlasts `d` liars that are named alone or keep silent, `⌊d/2⌋` that make pairs, and `⌊d/3⌋` of the last kind. **With more the run fails.** At 31/13/4 that is one to four, and not the 13 that privacy withstands.
- **The files aren't sealed.** A liar that seals could give two seats two things. What is in them any seat could ask for anyway, and it says nothing of inputs or outputs.
- **Waiting.** An honest seat that waits for a liar makes all others wait for it, and a liar can time that so that an honest seat gives up on an honest one. No longer wait helps against it. So whoever is asked for what it doesn't have yet **names whom it waits for**, and a seat that gives up puts that name into its file. If more than `c` say the same, the one they waited for and the one it named go (`pair`). Otherwise those two go with who said so (`gone`). Among them is always a liar: who is in a round has all messages of the last one, so whoever is named there sent its own to one and not to the other (`specs/tla/SeatWait.tla`).
- **What an honest seat can suffer by it.** It loses its place in this request and isn't barred. That happens to one with each liar that makes a pair, and to two with each that holds the run up in this way where no `c + 1` say the same. It rests on honest seats reaching each other, with their own step, within `waitMs`. One that is slower or cut off can be put out, and then maybe without a liar.
- **Nobody is named** if the dealing isn't of words or has no cover, and if more seats altered their input shares than stand by. Such a run ends with its time. So does one that a liar delays at every message by a little less than `waitMs`.
- Three named seats can't name a liar.
- **Traffic.** In a run that goes well the log and the seats carry nothing for it but what the engine sends since a liar can be named: 2.2 KB for a `split` of 32 bits among 27 seats, where it was 1.8 KB, over the gate of 2 KB (`bench/split/README.md`, measured). The cover makes the dealing larger by 3.6 KB for each try and each seat above `c`, at 31/13/4 about 65 KB for each try **[calc]**. A failed run puts some 176 KB for each seat that computed into the log, 4.7 MB for 27 **[calc]**.

**A fallback that is planned for:** if the review or the patent question stops step 2, a failed check ends the run, the whole group is dropped, and a new one needs a new dealing. Then a single seat can stop runs, at the cost of one failed run each time, and nothing names it. Privacy is the same.

### 6.6 The life of a group: the program `groups`

A batch program in Rust (`rust/private/groups-program`), in a domain of its own. Its module is `@chronolog/derivations/groups.wasm`. It is where split requests go, named groups (phase 3) too. An entry is a CBOR list; `seat` is 0, 1 or 2 in the order of the request, `try` counts from 0.

| Entry | By | Does, and what is refused |
|---|---|---|
| `["serve", key, provider]` | anybody | offers to be a seat: the ML-KEM-768 key to which owners seal, and a hash naming whose machines it runs on, or null. Nobody checks that |
| `["leave"]` | a seat | isn't asked any more. What was asked of it before goes on, with the key that it had then |
| `["ask", request]` | the asker | the request's canonical JSON; declares work and circuit. Refused: form; not one who may ask; a sole owner who isn't the asker; of named seats an output to others than `reply` (`opens`); a draft asked before; a seat that doesn't serve; below the minimum; a tolerance that the domain doesn't offer (`offer`); more than 64 of one asker or 1,024 in all |
| `["deal", request, try, [name, name, name], file]` | each owner | declares the dealing, also ahead for later tries. Refused: not an owner; late; dealt already; a name this owner used for this request |
| `["done", request, try, [hash, hash, hash]]` | a seat | §5.5. Refused before all owners dealt, and after `runMs` |
| `["fail", request, try, why]` | a seat | after it computed `check`, `message` (what another sent is no message), `told` (another said that it stopped) or `broken` (its own engine); before it `unreadable`, `other_circuit`, `incomplete`, `too_much`, `terms` or `busy`. They are `SPLIT_REASONS` of the sessions |
| `["gone", request, try, seat]` | another seat | ends the try, since that one is silent |
| `["again", request, try]` | asker, owner or seat | the next try, after one that failed or ran out of time |
| `["give", request]` | a seat | declares its sealed output, once two agreed |
| `["clear", request]` | the asker; anybody, 30 days after the latest try's time was up | removes it. It can't be asked again |

- **The program can't see inside a dealing.** The names of its three keys stand in the entry, each a hash of draft id, part and key, and a seat has to compare them with the file before it uses it (the sessions leave that to their caller, and have `dealingNames` for it). So the program can't notice a key reused for another part number or request: the owner's device draws fresh keys each time.
- **The seats' keys are those of the ask.** The row `keys` has them as they were then, and it stays so until the request is cleared. Owners seal to them and the seats know each other by them. So a seat that leaves, or serves with another key, breaks no run that was asked before, as long as it keeps the secret of the old one.
- **Everybody reads the config** by the query `groups/config/1`. So no host has to be told `dealMs` and `runMs`, by which it reckons when a try is over.
- It moves nothing and gives no right.

**Drawn groups add** these, and use `leave`, `ask`, `give` and `clear` as above. `epoch` counts from 0, `seat` is a place in the group:

| Entry | By | Does, and what is refused |
|---|---|---|
| `["stand", class, key, provider, number]` | an executor's name | §6.3. Refused: no account shown, or that of an agent, or with `hidden` no proof that is right (§5.7); one older than a day; barred; more than 1,024 of the class |
| `["prove"]` | a name, with `hidden` | §5.7: goes on for the next season. Refused: of somebody else; before the last week |
| `["there", hour, [[name, number], …]]` | anybody | counts up to 64. Refused: not in the hour of its call; a number that isn't the next |
| `["seed"]` | anybody | shows `from`, `seed` and `made` of `validators.draw` |
| `["lapsed", name]` | anybody | makes room: of one that was away for a week, or is no device of the log any more, or whose proof ran out |
| `["draw", request]` | anybody | the group, and who comes after it. Refused before there is the seed for it |
| `["share", request, file]` | each owner | declares the dealing, once |
| `["halt", request, try, rounds]` | a seat that computes | once in a try: it stopped after so many rounds, or null, since others did. Refused: null before anybody stopped; of another try |
| `["tell", request, try, file]` | a seat | once in a try: declares what it says of it (§6.5). Refused before all who compute halted, and for who stands by before all of those told |
| `["word", request, epoch, try, said]` | a seat | counts once `k` say the same, and may be changed until then. Refused: of another try. Whoever is out has a say too |
| `["renew", request, epoch, file]` | a holder of that epoch | declares the dealing of its own share to the seats of the next. In a kept group the first one begins it, a day after the last. Refused for who is out |
| `["keep", request, untilMs]` | the asker | keeps a `steady` group, a year at most. Never shorter than before |

What a seat says with `word`:

| `said` | Then |
|---|---|
| `["done", hash or null, …]` | that came out, from at least `2c + 1` seats. Not in a kept group: what it computes belongs to its task |
| `["pair", a, b]`, `["cheat", a]`, `["gone", a, …]` | they are out, and the next try begins with the first `2c + 1` of the others. `cheat` bars that person for 30 days, also in the last try. With fewer left, or after `redos` tries more, the run has **failed**. Refused for who is out already |
| `["took", a, …]` | said by the seats of the next epoch: these `2c + 1` or more holders dealt right, and the new shares are made from theirs. With that the epoch begins |

- **Spares first.** They hold shares of the same dealing, so a try with them costs no new shares, and shows nobody more than before.
- **No entry gives a seat to somebody from the queue without new shares.** Only a kept group does it: with the daily resharing, and as soon as its last spare computes. Then the seats that are out go to the next of the draw, `⌊n/4⌋` in all. To deal shares anew takes `2c + 1` seats, as many as to compute. So where the spares don't suffice any more nobody from the queue could help either.
- A failed check that names nobody ends the run with its time, since a group can't be drawn again by whoever spoils it. To ask again is a new request.
- **The program knows the risk of the group as it was drawn** (`risk_of`, 5% of all who stand lying) and compares it with the domain's. With up to `⌊n/4⌋` replaced it would be too much work for an entry: the owner's device reckons that before it seals, and the page shows that figure.
- **A seat's key is that of the draw** (row `sealing`), or of when it took the seat from another. So nobody can change a key under a run.

**The sessions run a drawn group** from the draw to the output (`packages/derivations/src/split`, `groups-program-drawn-seats.test.ts` with the real engine and the real draw in a log):

1. The first `2c + 1` seats that have a key and aren't out compute. The others stand by. Whoever lay down between the call and the draw has no key, and a spare takes that place from the start.
2. After the engine's check there is one more round. Each seat adds its share of the pad to its share of each output and shows the sum to all who compute. A seat goes on only if all `2c + 1` fit on one polynomial. At least `c + 1` of them are honest, and these alone say which polynomial it is. So what an honest seat opens is the right output under its pad, and the same bytes at all of them.
3. Each says `["done", …]` with that one hash for every seat that computed. Once `c + 1` did, **one** `give` is enough, from any of them. The file says nothing without the asker's `reply` secret.
4. `giveSplitOutput` gives it only for the hashes in the final row `outputs`. An asker who works with a seat reads the output at step 2, before the log has it. They get no second one by that: a request has one dealing, it is in the log before anybody computes, and all tries run on it, and only in epoch 0. `specs/tla/GroupReveals.tla` has these rules, each with a mutant.

5. After a run that failed each seat asks `nextOfTry` what it says next, until the log has who is out. Then the next try begins with step 1. The test has a liar in the engine, one in the round of the masked outputs, and a seat that does nothing, and each time the asker reads the right output.

**What it doesn't do yet.** No session keeps a group: `renew`, `took` and `keep` are entries that none writes, and the renewal of `engine-life` is run by its tests alone. So epochs after the first have been run with the real draw, the real seeds and the real resharing, and not with an engine.

**A domain's minimums** stand in the program's config, `[dealMs, runMs, askers, [c, named, providers, risk5], marginMs, hidden, offers]`: how many have to be withstood, whether seats may be named, at how many declared providers they are, and the greatest risk of a drawn group (16 bytes, parts of 2^95). The program refuses an ask below them, by `meets` of the crate `runs`. `hidden` is §5.7.

**What a domain offers** is `offers`: up to four `[c, d, redos]`, or none. With some, an ask for a drawn group has to be just one of them (`on_offer` of the crate `runs`), and `named` has to be false. A config with an offer that nobody could ask for is none. Somebody's device takes the first that is enough for them (`askingFor` of the sessions), before anything is written. So a request says which offer it took and not what somebody wanted. Who learns the tolerance itself, and why it isn't hidden from them: [PC §12.8](PRIVATE_COMPUTE.md).

**A kept group** holds a standing task's hidden state between slots:

- **Resharing at each epoch** (a day by default), and when a seat is replaced: each of `2c + 1` holders deals its own share anew with the right to check of §6.4, and the new shares are the known combination of those. Old shares and new ones together say nothing, as long as no more than `c` of *one* epoch are in one hand.
- **A replaced seat's old share is worthless only after the next resharing.** So a replacement and a resharing are one step, never two.
- At most `⌊n/4⌋` replacements before the asker is asked; then a new group, which is a new draw and is shown as one.
- **Nobody can check that old shares were erased.** The page says: "unless 14 of those who held it in one day work together".
- If fewer than `k` are left, the secret is lost. The owner's device keeps the input and deals again when it is next on. It is told beforehand that this can happen.

### 6.7 Everybody's devices

| Class | Who | What it gets |
|---|---|---|
| `short` | phones and tabs, while the app is on the screen or on the charger with the app open; laptops | groups for runs of at most 2 minutes and 20 MB for each seat, by `cost` of §5.2; checks of public runs |
| `steady` | whatever was there in 9 of 10 calls for a week | runs of hours, kept groups, standing tasks |

- **On by default** in every app of an admitted person, with one switch, and said once in plain words when the app is first opened. Off means off at once: running seats are handed to spares.
- **What the device gives** is one pure function `gives(signals, settings) → caps`, asked before each `take` and every 10 seconds. Unless the person says otherwise: on the charger or above 80%, on a connection that isn't metered, a quarter of one core, 256 MB, nothing while the device is hot or busy. Where a browser tells none of that, the class is `short` and the cap half a core while the tab is visible.
- **A seat is the person's, not the device's.** Their devices agree by a lease in the person's own group who holds it. So two of them never hold two seats of one group.
- **The name is used for nothing else,** has keys of its own, and speaks through the relay. Its key and its mark are built (§5.7), and the relay is there, but no device is made to use it yet. What it earns goes to a sealed name (§5.7, the ledger's); until that exists, pay to an executor's name names nobody but adds up in the open, and the switch says so.
- **Strangers' code:** a seat runs the engine on a list of gates and never the program. Compiling is a derivation that others made. The engine runs in a worker or process of its own without the keys of the person, with a fixed memory.
- **What it costs somebody who takes part** is shown each week: time, data, and what came in.

**Carrying the messages.** A seat speaks with up to 30 others. `log-peer-mesh.ts` holds 16 links at most and is another session's. So messages go sealed (§5.3) over links where there are some, over `link-stream` between servers, and otherwise through the seat that opens in that round. Nobody is forced to a direct connection: a direct link shows an address to the other seat, so **names that want to stay unlinked use the relay alone**, at the price of its delay. In a class `short` group every layer costs one exchange with the opening seat and back.

### 6.8 What a group still doesn't protect from

PC §12.6, unchanged. Two lines are added by this plan: whoever holds many seats can make runs fail (§6.3), and a compiler or program that opens too much does so in every mode: `opens` is shown to the person by name.

---

## 7. Work packages

P1's rules for everybody hold (§8 there): own files only, proofs in the package, each rule taken out once and its check must then fail, commit by path. A package is done when the five points of [PRIVATE_COMPUTE_STATUS.md](PRIVATE_COMPUTE_STATUS.md) hold.

**To keep files apart:**

- All new Rust in Chronolog stands in **one new workspace `rust/private/`**, since `rust/core/Cargo.toml` is being changed by the rights session. PP's `rust/core/runs` and `rust/core/shares` are `rust/private/runs` and `rust/private/shares`.
- **Z2 makes all empty crates and packages in one commit,** with their lines in `pnpm-lock.yaml`, `tsconfig.base.json` and `tools/lib/packages.ts`. After that nobody edits these lists.
- **`packages/wasm-os/src/cli.ts` is P1's (D).** When D is done it passes to 2C, then to 3F. Each command lies in a file of its own; `cli.ts` gets one line for it.
- `TLC_MODELS`, `VECTOR_SUITES` and `crates/modules.sha256` of the ledger, the lists in `tools/verify-crypto.ts` and `packages/verify/src/tla-specs.test.ts`: single lines, one after the other, never in one commit with something else.
- Two more workspaces' builds run in `verify:formal` and `check:all`; whoever adds a crate adds its check.

### Before the phases

**Z1. The prover in Chronolog.** *Now, unless the rights session has begun it for `grants`; ask first.*
Owns `tools/prove-rust.ts`, `proofs/aeneas/**` (pins, shared lemmas), its line in `tools/verify-formal.ts`. Moves what `scripts/contracts.sh prove` of the ledger does into one tool for both: same pins, same refusals, and a memory of what passed (PP §6.2, §6.7). The ledger's script goes over to it after 0.17.0.

**Z2. The crate `runs`, and the empty places.** *Now.*
Owns `rust/private/Cargo.toml`, `rust/private/runs/src/{lib,form,readers,shape,wasm}.rs` with `proof/`, `packages/derivations/{src/modes.ts,wasm}`, `tools/build-runs-wasm.ts` (the module for TypeScript). Gives the form of `runs` for all modes, `readers`, `no_weaker`, `shape(withstand) → { n, c, d, k }`, the provider cap, the domain's minimums. **Proved (Lean):** PP §5.1's rows; `shape` never gives fewer than `c + 1` to read. **Compared:** P1's reader in `runs.ts` and this one on the same vectors for `trusted`.

### Phase 2

| | Owns | Gives | Proved, modelled | Needs |
|---|---|---|---|---|
| **2A** core of tasks | `rust/private/standing/**`, `packages/derivations/{src/standing,ref}/**` with vectors | task form and ids, `due`, `turn`, `leaf`, `recordOf`'s slot part, `may_act` | Lean: `due` is one time for one slot and rises; one seat has the turn at any time; `may_act` once and in time; a leaf fixes task, slot, result and act. ProVerif `specs/crypto/standing_task.pv`: opening one slot shows no other's output; a box for one task or seat opens under no other. Controls: one key for all slots; no seat in the `aad` | – **now** |
| **2B** program `tasks` | `rust/private/tasks-program/**`, `tools/build-tasks-program.ts`, `specs/tla/Firing*` | §4.7 | TLA `Firing`: two seats, a late one, an ended task, a changed task, a clock that is off. Each slot acts at most once; what was due is fired or counted as missed. Mutants: act without the row's key; turn by arrival; no end date. Property test against a small second writing | 2A |
| **2C** running tasks | chronolog-os: `packages/wasm-os/src/task-step.ts`, `task-runner.ts`, `every.ts`, `verification/tla/TaskRunner*`, `tests/task*.test.ts`, `docs/STANDING_TASKS.md`; later the line in `cli.ts` | `chronolog every`, and `serve --executor` also runs tasks | a model over `task-step.ts` itself: crash at each point, no slot run twice with two outputs in beats, the timer neither forgets nor spins (the rules of the ledger's `wake.ts`) | P1 C and D, 2A |
| **2D** contract `tasks` | ledger: `crates/contracts/tasks/**`, `crates/contracts/tasks_base/**` with `proof/`, `formal/tla/StandingTasks*`, `docs/specs/32-STANDING-TASKS.md` (next free number) | §4.6 | the laws of §4.6; TLA: owner, seats, standby, checkers may lie, sleep or agree, as long as the checkers' account holds. Mutants: one bond for all bills; silence pays; `done` unbounded | P1 E, 2A (copied word for word with `SOURCE.md`, or by an npm release: owner's decision 4) |
| **2E** kit and desk | ledger: `packages/kit/src/tasks.ts`, `packages/runtime/src/tasks-desk.ts`, their tests, `conformance/standing-tasks.test.ts` | plans; the desk; what a person reads before `begin` | module, native Rust and kit give the same on random runs | P1 F, 2D |
| **2F** receipts | chronolog-os: `packages/wasm-os/src/model-receipt.ts`, `outside-receipt.ts`, `packages/model-check/**`, `docs/MODEL_RECEIPTS.md` | §4.8 | **no proof.** Measured: false alarms and misses for at least two GPU kinds, two quantisations, another model in its place, another text from the same model. Recorded with the numbers of runs | measuring **now**; the verdict after P1 C |
| **2H** all of it once | ledger: `examples/standing-task/**` | a price watch over two days of made-up time: pays once, is caught lying once, fails over once, one model call | its entries are played against both models | 2B to 2F |

*Order:* 2A → 2B, 2C → 2D → 2E → 2H. 2C and 2B need nothing of the ledger, so unpaid tasks work first.

### Phase 3

| | Owns | Gives | Proved, modelled | Needs |
|---|---|---|---|---|
| **3A** ring and shares | `rust/private/shares/**` with `proof/`, `specs/crypto/split_dealing.pv` | `GR(2^k, m)`, points, both sharings, dealing and opening, check of a dealing, resharing | Lean: the ring is one and the 31 points differ by units; any `t` shares say nothing (a bijection), `t + 1` give the word; a wrong dealing passes at most `1` in `2^64` of the coefficients; resharing keeps word and degree, and two epochs' `t` say nothing; rep3: no two seats get different parts. ProVerif: dealings as PP §5.2. Python reference for vectors, `rust/private/shares/ref/` | – **now** |
| **3B** engine | `rust/private/engine/**` with `proof/`, `bench/split/**` | §5.3, both schemes, `cost`, one Wasm module and the native crate | Lean over the local steps: the shares after each gate stand for the gate's word; for **any** messages of `t` seats the honest shares stand for that word plus a number that follows from those messages alone; a non-zero one passes the check at most so often; what is opened is uniform. **Not proved:** the whole as a simulation. That is for the review. Tests: an engine made to lie at every message of a small circuit; each of §2.4's rules taken out and the attack of Brüggemann and Schneider then works | 3A's ring; gates of §5.2 **now** |
| **3C** circuits | *not ours:* the builder of `SECRET_PROGRAMS.md`. 3B gives them `rust/private/engine/GATES.md`, one page | the compiler's output in §5.2's gates | PP §5.10 | – |
| **3D** sessions of a group | `packages/derivations/src/split/**` (`@chronolog/derivations/split`) | dealing and request in TypeScript, pair keys, sealed messages, carriers (link stream, data stream, through a seat), seed and messages of each round on disk, worker | `split-step.tla.ts` over the real functions of `step.ts`: no message of one attempt taken in another; after a crash never two different messages for one place; no output before the check; the asker never gets those of two attempts | 3A, 3B |
| **3E** program `groups`, named part | `rust/private/groups-program/**`, `tools/build-groups-program.ts`, `specs/tla/GroupLife*` (three seats) | §6.6 for named groups | TLA `GroupLife`: nothing opens before the check; no weaker shape in a redo; old dealings never reused. Mutants as PP §5.7 | Z2, 3A |
| **3F** seats and commands | chronolog-os: `packages/wasm-os/src/split-seat.ts`, `run-private.ts`, `tests/split*.test.ts`, `docs/PRIVATE_RUNS.md`; after 2C the line in `cli.ts` | `serve --split`, `run --private --with`, the same for `every` | by test: no plaintext, seed or share in any log, row, blob or file of one seat; the command has shown the names before it deals | 3D, 3E, 2C |
| **3G** MP-SPDZ beside it | `tools/mp-spdz/**` (pinned 0.4.4, fetched and checked by hash), `test/split-oracle/**` | our six gates as `.mpc`; the same circuits and public inputs in our evaluator, our engine, MP-SPDZ and the Wasm; speeds side by side | comparison only | gates of §5.2 **now** |
| **3I** prepared secrets | `rust/private/outcome/**` with `proof/`, `specs/crypto/outcome_tokens.pv` | §5.6: making, the circuit part, the check that a program calls (none does yet) | Lean: an accepted act is the circuit's word; each `j` once. ProVerif: `t` seats and all but one owner can't forge; a held-back act fails. Control: no slot in the word; one owner's secrets for all | 3A |
| **3K** contract `group_work` | ledger: `crates/contracts/group_work/**`, its base with `proof/`, `formal/tla/GroupWork*`, `packages/kit/src/group-work.ts`, `packages/runtime/src/group-desk.ts`, `conformance/group-work.test.ts`, `docs/specs/33-GROUP-WORK.md` | §5.8 | Lean: it adds up; paid once, only with `k` equal leaves; a pair costs no bond. TLA: with at most `t` liars a seat that did its work and whose run succeeded is paid | 2D, 3E |
| **3S** seats in two halves, names | `rust/zk-seat/**`, `packages/zk-seat/**`, `specs/crypto/seat_marks.pv`, new `packages/home-identity/src/name-*.ts` | PROOFS_BY_DESIGN §10.7 steps 1 to 6: two digests, number in the mark, the mark of a place, the box of a name's secrets | every forgery of §10.7 step 3 refused; vectors in Rust, JavaScript and Lean; ProVerif: marks of one person in two places can't be joined | **Steps 1 to 3 are built** (`lasting`, with both digests and the number in the mark). Open: ProVerif, the box of a name's secrets, outside review |
| **3P** contract `hidden` | ledger: `crates/contracts/hidden/**`, `hidden_base/**` with `proof/`, `formal/tla/Hidden*`, `packages/kit/src/purse.ts`, `packages/runtime/src/purses.ts` | Spec 28 §6.2 to §6.4 | Lean: a coin, a purse, a pass once; no more out than in; `back` is the maker's by what the proof says. Attacks of Spec 28 §6.6 step 5 from beginning to end | 3S; "this statement was shown" (C5) |
| **3Q** asks from a purse | ledger: `packages/kit/src/anon-ask.ts`, `packages/runtime/src/anon-desk.ts`, `crates/contracts/anon/**` (the base that all three contracts call), `conformance/anon-ask.test.ts`. The call in `compute`, `tasks` and `group_work` is made by their owners | §5.7 | ProVerif `specs/crypto/anon_ask.pv`: two askers who swap asks look alike to log, seats and relay, each alone. By test: refused without the relay; an entry searched for everything that names the person. Then the search for links (§10.7 step 13) over made-up tasks | 3P, 3K, the relay |
| **3H** all of it once | ledger: `examples/private-run/**` | three servers of three people; a fund's risk check over two owners' data; one seat lies, one leaves; an act by prepared secrets | entries played against `GroupLife` and `GroupWork` | 3F, 3I, 3K |

*Order:* 3A → 3B → 3D → 3F, with 3E beside. Useful without the ledger from 3F on. 3S → 3P → 3Q is a line of its own and holds up nothing but anonymity, and the mark for 4D.

**First measurement, and it decides:** 3B's prototype of products and `split` for both schemes, as a module in Chromium and natively, with 31 seats in one machine and with delays of 50 ms. If `split` in `gr32-v1` can't be brought below about 2 KB for 32 bits, drawn groups get a rule in the compiler against wide comparisons before phase 4 begins.

### Phase 4

| | Owns | Gives | Proved, modelled | Needs |
|---|---|---|---|---|
| **4A** draw and risk | `rust/private/draw/**` with `proof/`, `formal`-side evaluator `specs/lean/draw/**` | `drawn`, `next_seat`, `risk`, and `risk_of` the group that was drawn, over redos and replacements too | Lean: one seat for a name; same group for all; the cap holds for what was declared; `risk` is never below the share of groups with `k` bad ones, over different people; `risk_of` neither, for the parts that the limit makes and any spread of the bad ones; tries add up. Table of §6.1 and §6.2 made by a test from the function | – **now** |
| **4B** program `groups`, drawn part | `rust/private/groups-program/src/{shown,names,stand,drawn,epoch}.rs`, `specs/tla/{ExecutorCall,GroupKept}*` | §6.3, §6.6 | TLA: request and owners final before the seed (mutant: `now` with two owners); `GroupKept`: an adversary that keeps every share it ever had reads only if it held `k` of one epoch. Mutants: replacement without resharing; disputed pair kept; weaker redo | 3E, 4A. The seed is a row that a program can be shown already |
| **4C** pair, spares, resharing in the engine | `rust/private/engine-life/**` with `proof/` | §6.5, spares, moving a run to another seat | Lean: a pair that `k` seats name has a liar; what is opened for it is uniform. An engine that lies at each message gets itself or a pair with itself named. TLA over the real step function: spares never send in flight | 3B, 4A; lawyer's word on §2.5 before release |
| **4D** names of executors | `rust/private/groups-program/src/names.rs`, `packages/derivations/src/split/names.ts` (**built**); `packages/executor-name/**` (the rest) | built: `stand`, `prove` and `ask` with marks. Open: keeping a name's keys and chain, a lease among one's own devices, all through the relay | `HiddenNames`, `HiddenAsks` with their mutants. Open: `lease.tla.ts` over the real function: never two seats for one person in a group, also after a split | `ownSeat()` of §5.7, the relay |
| **4E** what a device gives | `packages/executor/**` (browser, Node, hooks for iOS and Android), `packages/ui/src/executor/**` | `gives`, classes, the switch, weekly account, worker with fixed memory | by a model over `gives`: off is off within one look; never above a cap. By test with real signals in Chromium; **phones: time, heat, battery and data measured and recorded, or the class `short` stays off there** | 3D, 4D |
| **4F** on by default, and the words | chronolog-os: `packages/wasm-os/src/run-drawn.ts`, tests; ledger: `packages/page/src/executor-*.ts`, `packages/kit/src/risk-words.ts` | `run --private` without names; the sentence before sealing; minimums of a domain in the kit | the sentence follows from `readers` and `risk` of the same `runs` that is signed (PP §5.12), checked by `@chronolog/ui`'s `means` | 4B, 4C, 4E |
| **4G** pay for drawn work | ledger: new files `drawn.rs` in `group_work`, its base's proofs, `packages/kit/src/executor-pay.ts` | seats from the draw; weekly settlement by beats; to sealed names | Lean: pay only to seats of the group that was drawn; each leaf once | 3K, 4B; 3P for sealed names |
| **4H** all of it once | ledger: `examples/drawn-group/**`, `test/many-seats/**` | 200 made-up people, 40 dishonest, a month of made-up time: shares that the adversary collected against `risk` and `GroupKept`; a kept group through 20 replacements; three real machines and two browsers in one group | the count of bad groups lies within what `risk` says | all |

*Order:* 4A → 4B; 4C and 4D beside it → 4E → 4F, 4G → 4H. **On by default is the last switch,** and PP §8's gate for phase 4 stands before it.

### All together

```text
now              Z1  Z2  2A  2F*  3A─3B*  3G  3S*  4A            * up to where it says
after P1 C, D    2B  2C  3D  3E ─ 3F          4B  4C
after 0.17.0
 and P1 E, F     2D ─ 2E ─ 2H      3K ─ 3I ─ 3H
after 3S, C5     3P ─ 3Q           4D ─ 4E ─ 4F ─ 4G ─ 4H
```

| Where it could collide | With whom |
|---|---|
| Z1 | the rights session, which needs it for `grants` |
| Z2's one commit in `tsconfig.base.json`, `pnpm-lock.yaml` | P1 A, `packages/relay` |
| `cli.ts` | P1 D, then 2C, then 3F |
| 3B's gates | the builder of `SECRET_PROGRAMS.md` |
| 3S | whoever works on seats and names in `home-identity`; new files only |
| all ledger packages | the 0.17.0 session, then P1 E and F |

---

## 8. What is proved, and what isn't

Added to PP §5 and §7; where a row differs from PP §5.7 and §5.8, this holds, since the engine is now ours.

| | By |
|---|---|
| Shares hide, rebuild, are checked and renewed | Lean over the Rust that runs (3A) |
| Each gate, and that every lie in it is an added number | Lean (3B). PP counted this as literature, for MP-SPDZ |
| The check finds an added number, with a counted chance | Lean (3B) |
| **That the whole protocol shows `t` seats nothing** | literature for the parts: Araki 2016, Damgård–Nielsen 2007, Genkin and others 2014 (only additive lies are possible), Goyal–Song 2020. Over our ring, with one check for both schemes and with segments: **outside review** |
| The pair | Lean that it has a liar (4C); that its openings show nothing: review |
| Each person stands once, a name ends with its season, and an ask has one of eight passes | TLA, tests, and Lean for the dates. **That a mark and a proof tell nobody who it is:** assumed of `rust/zk-seat`, for the outside review |
| The engine runs the same everywhere | vectors; one module in Node, Chromium, Firefox, WebKit, and the native crate |
| It computes what the Wasm does | PP §5.10 for the circuit, 3B for the gates, 3G as a comparison |
| No secret in times or memory accesses of a seat | the engine's work follows from the circuit alone. By form, and a test that counts steps. What the processor does with it: nothing |

**Assumed by name:** ML-KEM-768, ML-DSA-65, AES-256-GCM, SHA-256, BLAKE3 (marks, and the proofs over it), HKDF as a source of masks, good random numbers on each device, and that no `k` seats of a group work together. All of it is post-quantum. The sharing itself needs no assumption about computing power; the seeds that shorten it do.

**For the outside review** (to PC §14's list): the check over `GR(2^k, 45)` for both schemes; random bits mod `2^(k+2)` and their use mod 2; spares that listen; the pair; prepared secrets; `now` for one owner; the dealing's check with 0 and 1; the circuit `lasting` and what its claims give away (§5.7).

---

## 9. Gates

| | Stands before |
|---|---|
| **2** | acting with money: `tasks_keep`, `act_once`, `act_within`, `line_silent`, `Firing`. Receipts say `claimed`, with the measured rates |
| **3** | other people's data: 3A's and 3B's laws, `GroupLife`, `split_dealing.pv`, the lying engine, 3G equal on all gates, **outside review of the engine for three**. Before it: one's own data, with the sentence "not reviewed" |
| **3, anonymous** | Spec 28 §6.6 whole. The relay run by somebody who reads neither the log nor the desk |
| **4** | `risk`, `drawn`, `GroupKept`, dealing and resharing; outside review of the engine for 31 and of the pair; phones measured; the lawyer on §2.5. Then on by default |

---

## 10. For the owner

1. **The engine is our own, and is reviewed from outside before others' data.** MP-SPDZ only in tests. *Proposed: yes.* Somebody has to be paid for that review.
2. **Default shape 31 seats, 14 to read, 4 may be away,** in place of 21 and 11. *Proposed: yes.* And up to which risk at 5% dishonest a run may start without asking: proposed `10^-6`, above it the device asks.
3. **Phones.** They take seats in short runs while the app is open, in a pool of their own whose risk is shown. The other way is phones only as checkers, and no `short` pool. *Proposed: build it, and switch it on by default once measured.*
4. **Whether the ledger copies the crates `runs`, `standing`, `draw` and `outcome` word for word,** as it does the state tree's (PP §9, 3). *Proposed: yes.*
5. **A patent lawyer** on naming cheaters (§2.5), before phase 4 is released.
6. **Whether an act counts at once** if its limit for a period is no more than the bond (§4.5). *Proposed: yes, since waiting makes most tasks useless.*
7. **Three people or organisations as the first named executors,** who have nothing to do with each other. Without them phase 3 has no users.
8. **Anonymity comes only with hidden coins,** so in phase 3 and after its own review, and not partly in phase 2.

---

## 11. Sources

MP-SPDZ: [repository and protocol table](https://github.com/data61/MP-SPDZ), [releases](https://github.com/data61/MP-SPDZ/releases), [network](https://mp-spdz.readthedocs.io/en/latest/networking.html), [security fixes](https://mp-spdz.readthedocs.io/en/latest/security-fixes.html). Survey of frameworks: [arXiv 2612.01541](https://arxiv.org/pdf/2612.01541). Brüggemann, Schneider, EUROCRYPT 2026: [PDF](https://encrypto.de/papers/BS26.pdf). Keller, Navot, Tyagi, *Off-Key*: [2026/2533](https://eprint.iacr.org/2026/2533).

Protocols: Goyal, Song, *Malicious security comes free in honest-majority MPC*: [2020/134](https://eprint.iacr.org/2020/134). Goyal, Song, Zhu, *Guaranteed output delivery comes free in honest majority MPC*, CRYPTO 2020: [2020/189](https://eprint.iacr.org/2020/189). Goyal and others, *ATLAS*, CRYPTO 2021: [2021/833](https://eprint.iacr.org/2021/833). Abspoel, Cramer, Damgård, Escudero, Yuan, Galois rings for computing mod `p^k`: [2019/872](https://eprint.iacr.org/2019/872). Abspoel, Dalskov, Escudero, Nof, rings for any number of parties: [2019/1298](https://eprint.iacr.org/2019/1298). Lindell, Nof, CCS 2017: [PDF](https://acmccs.github.io/papers/p259-lindellA.pdf).

Patents: [US 11,050,762](https://patents.google.com/patent/US11050762), [US 11,818,255](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/11818255). iOS in the background: [Apple developer forum](https://developer.apple.com/forums/thread/685525).

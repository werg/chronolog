# Standing tasks

The specification of standing tasks, which the code cites by these section numbers. The rest of the plan it was part of was about computing on hidden data, which was taken out: see [PRIVATE_COMPUTE.md](PRIVATE_COMPUTE.md).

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


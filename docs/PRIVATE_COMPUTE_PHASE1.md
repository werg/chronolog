# Private computing, phase 1: what to build, and who builds which part

Status: plan, 1 January 2027. Nothing here is built. It makes row 1 of [PRIVATE_COMPUTE.md](PRIVATE_COMPUTE.md) §15 concrete: `trusted` runs of any program on a server that the asker named, checked, and paid where that is wanted. Every statement about existing code was read in the code. The sealing (§3) is **our own composition** of reviewed parts and needs a review before anything of value rests on it. Each package comes with its proofs and models (§8); how they fit into the whole is in `PRIVATE_COMPUTE_PROOFS.md`, by another agent.

## 1. In short

- **One new object, the run request.** It names a run and how it may be run (`runs`). Derivation nodes, run records, `drvHash` and run ids stay as they are.
- **One content key per request** seals the input to the executor. From it follow the salt that hides the run and its result, and the key of the output. Whoever can open the input can open the output and check both.
- **Two places to ask,** with the same request, executor and checkers: `$builders` for unpaid work (one's own server, friends), and the ledger's contract `compute` for paid work.
- **What is claimed is 40 bytes:** a hash of the outcome and the units of fuel. Whoever runs the request again should get the same 40 bytes. Two who got different ones disagree, and that alone doesn't show who is wrong: that takes a judge.
- **Peers check each other, and are paid for it.** In the paid market a coin that nobody knew before the claim decides whether other executors run the job again. They are paid whether or not they find anything, and risk only a stake that an honest one never loses (§5.3).
- **Nobody arbitrates alone.** In `$builders` enough verifiers who ran it again decide. In the ledger enough checkers of the market's account do. It is their word, and the verdict says so; a run that the log makes itself, or a proof, comes later. If they say nothing, nobody is paid out of the escrow.
- **Nothing is done again by itself.** A run that failed, was refused or came late is asked for anew. With drawn executors the request gets a number of redos, and after the last one the run fails and says so.
- **Not in phase 1:** `split` and `keyed`, standing tasks, batched pay, drawn executors, standbys, model calls, outside services, anonymous asks, padding of sizes.

## 2. What the design said that the code does not

These are corrected in PRIVATE_COMPUTE.md too.

| The design | What is so | What follows |
|---|---|---|
| `runs` is added to derivation nodes, step requests and run records (§3.2, §15) | A node's hash is its memo key, and a record's hash is the run id. With `runs` inside, one run in two modes would be two runs, against §3.1. Readers refuse any other key (`derivation-shape.ts`, `drv-node.mjs`, `readRunRecord`). There is no step request in the code: a step of a job is a run record (`recordsOf`) | `runs` stands in the request, which names the run |
| Inputs are sealed, so the log shows nothing (§6.4) | A run id and an output hash are plain hashes. Whoever guesses the input confirms it | Both are salted in sealed requests (§3.2) |
| `chronolog run ./x.wasm` exists and gets an option (§3.3) | `cli.ts` has only `run export` and `run check`. There is no `chronolog serve` | Both are new |
| The contract decides by re-execution, as `watch` does (§8.2) | `watch` runs one *batch step* again, with little fuel. No contract can run a WASI process | The verdict is what the market's checkers ran and recorded |
| `jobs` merges into the contract (§8.5) | It is a list of things to do outside, such as a payout by a bank. No money lies with it, and nothing could be run again | `jobs` stays |
| `$builders` needs deadlines; DERIVATIONS.md says there can be none | That text is older than `ctx.before` (docs/FINALITY.md): voters close the domain past each time a program asks about, so an entry can't be dated back | The deadline is enforced in the program |
| Execution claims are new | Entry notes have had `execution` claims for the log's own steps (`@chronolog/derivations`). `$builders` has none | The notes stay. `$builders` gets the kind |
| Half of the lost bond is destroyed (§8.2) | Not needed: the rest goes to the buyer, so challenging oneself costs that half as well | `slash_split` and its proof stay |
| Bond of at least `gain / spot` (§8.1) | By challenging oneself one saves the challenger's share `c`. Not every checker is honest: a share `h` of them is. And one bond over many open claims deters from none but the first | `gain / (spot · h · (1 − c))`, **locked for each open job** (`locked` of §6), never one sum for all of them. With drawn peers: §5.3 |
| A presence seed picks the spot checks (§8.1) | No contract can read that seed: nothing in a program's question has it. It is also public an hour before its period, so a cheat could wait for an hour in which it isn't picked | The buyer's secret and the claim make the coin (§5.3) |
| Docs disagree (§2) | Threads are built: WASI_PROCESSES.md line 272 is out of date. Private domains run derivations: PROC_HTTP.md line 115 is out of date | Package B corrects both lines |

**No change is needed in** `domain-fold.ts`, `log-rules.ts`, the kernel, the codec, `peer-session`, or the records package.

## 3. Formats

All are in `@chronolog/derivations/runs` (package A), pure TypeScript, for browsers too. `canonicalJson` and SHA-256 as everywhere. `tag ‖ 0x00` stands before what is hashed. Exactly the named fields, or refused. Lowercase hex; `ref` is `cas:sha256-<64 hex>`.

- **Ids in hashes and in `aad`** (run id, draft id, request id, `to`) are their 32 bytes, not their hex text. `HKDF` is HKDF-SHA256 of the key, the salt and the info, in that order.
- **JSON content** (work, output, opening) is refused if it isn't canonical to the byte, holds more than 1,000,000 values, or is more than 34 deep. Base64 is the standard alphabet with its padding. `nodes` stand in the order of their hashes, each once.
- **One content** is at most 16 MiB as it is stored, so a work that is to be sealed is at most 16 MiB less the 1,185 bytes that the box adds.

### 3.1 The work: `chronolog-run-work/v1`

What the executor needs, as canonical JSON:

```text
{ format, record: RunRecord, nodes: [{ hash, links, base64 }] }
```

It is a run bundle without an outcome (`RunBundle` has to name one, and `exportRun` finds the nodes by running, which is what the asker wants to avoid). `nodes` are all nodes reached from `record.fn` and from the references in `inputs` and `context`, by links. What the OS image has is left out. At most 16 MiB (`MAX_BLOB_BYTES`), sealed or not. Whether a node's bytes are those of its hash shows when it is stored.

### 3.2 The request: `chronolog-run-request/v1`

```text
{ format,
  run:     64 hex     the run id; if sealed, its commitment
  work:    ref        public: the work. Sealed: the box
  sealed:  boolean
  maxFuel: integer    the most units that may be claimed, 1 to 2^53 - 1
  runs:    { mode: 'trusted', executor: 64 hex } }
```

| Value | Is |
|---|---|
| request id | `sha256('chronolog-run-request/v1' ‖ 0 ‖ canonicalJson(request without format))` |
| draft id | `sha256('chronolog-run-draft/v1' ‖ 0 ‖ canonicalJson(request without format and work))`: what the box is bound to, since the box can't name its own hash |
| salt | sealed: `HKDF-SHA256(key, salt = '', info = 'chronolog-run-salt/v1', 32)`. Public: 32 zero bytes |
| `run`, sealed | `sha256('chronolog-run-commit/v1' ‖ 0 ‖ salt ‖ run id)` |

`executor` is the id by which the place of the ask knows them: a key id in a log, a principal in a ledger. Price, deadline and who asks are no part of it: they are terms of the ask. A later mode gets its fields in `runs` with its own phase. Nothing here ranks modes: whether one request is weaker than another goes by who can read the input (PRIVATE_COMPUTE_PROOFS.md (on the branch `private-compute`) §5.1), and a device decides that before it seals.

**Signed by** the entry that asks. There is no signature of its own.

### 3.3 The box: `chronolog-run-box/v1`

The asker draws a random 32-byte `key` for each request.

```text
'chronolog-run-box/v1' ‖ 0
  ‖ enc   1,088 B   ┐ mlkemSealBase(executor's ML-KEM-768 key, key,
  ‖ wrap     48 B   ┘   info = 'chronolog-run-box/v1', aad = draft id)
  ‖ nonce    12 B   random
  ‖ AES-256-GCM(HKDF(key, '', 'chronolog-run-input/v1', 32), nonce, aad = draft id, work)
```

The box's `ref` is known once it is stored. So `sealWork` gives a *draft* and the box, and `runRequest(draft, ref)` makes the request.

Whoever opens it checks, in this order: the wrap, the tag, the form of the work, `runIdOf(record)`, and that the commitment with the salt *from this key* is the request's `run`. The last check matters: AES-GCM alone lets somebody make one ciphertext that opens to two texts under two keys, and so show the checkers another input than the executor got. The commitment fixes the key as well as the run.

### 3.4 The output: `chronolog-run-output/v1`

Canonical JSON `{ format, output, nodes }`, where `nodes` are what `output` names and the work didn't bring. Public: as it is. Sealed:

```text
'chronolog-run-output/v1' ‖ 0 ‖ nonce 12 B
  ‖ AES-256-GCM(HKDF(key, '', 'chronolog-run-output/v1', 32), nonce, aad = request id, the JSON)
```

So the asker needs no delivery key, and a checker can see whether what was delivered is the output. The asker's device keeps `key` until it has the output.

### 3.5 What is claimed: 40 bytes

```text
result = sha256('chronolog-run-result/v1' ‖ 0 ‖ salt ‖ resultOfRun)     32 B
units  = usage.wasmOps of the output, big-endian                          8 B
```

`resultOfRun` is the 36 bytes that `run-record.ts` has now: exit code and hash of the whole output. That output contains `usage`, so the fuel is fixed by the run too. An output without usage (`{ rejected }`) counts `maxFuel`. Units stand beside the hash because a contract has to reckon with them: a false number is as wrong as a false hash.

**40 bytes `ff`** is what checkers say where the run is fine but the claimed output can't be had as content, or does not open to it. **Nobody may claim these bytes:** both programs refuse that as malformed, or an executor who delivers nothing would agree with the checkers and be paid.

### 3.6 An opening: `chronolog-run-opening/v1`

Shows a sealed request to checkers, and is needed only for a check by others. Made by the asker or by the executor, who both have the key. Canonical JSON:

```text
{ format, request: 64 hex, wraps: [{ to: 64 hex, enc: base64, wrap: base64 }] }    at most 16
mlkemSealBase(checker's key, key, info = 'chronolog-run-opening/v1', aad = request id ‖ to)
```

From 1 to 16 wraps, each `to` once.

A false one shows itself by §3.3, and then counts as none. **Checkers who get an opening read the input.** Who asks with a sealed request at some place accepts that the checkers of that place can be shown it in a dispute. In the paid market peers can be drawn to read it too, if the asker chose that (§5.3). The CLI says so before it seals.

### 3.7 What stays visible

Who asked whom, when, the sizes of box and output, `maxFuel`, units, the deadline, and the price if paid. Fuel can depend on the input. Then whoever has a guess of the input can run the program on it and compare the units, so the salt hides a guess only as far as the fuel does. Who minds that takes a program whose fuel doesn't depend on it.

## 4. Unpaid: `$builders`

What is decided stands in `packages/derivations/src/execution-rules.ts`: pure functions of request, claim, time and limits, without imports, so that the program bundles them, a model runs them and a prover can read them. `shared/execution.mjs` reads and writes the state around them; `builders.mjs` calls it. State gets `executors` and `requests`. An execution claim lies among the other claims, with `drvRef` = request id and `outputRef` = the 40 bytes as 80 hex digits. So challenge, vote, reopen, fault and pardon work on it unchanged, except that the check of an output's form goes by kind.

| Action | Who | Input | Refused with |
|---|---|---|---|
| `serve` | a member, for themselves | `{ key: base64 of 1,184 B, maxFuel }`, or `{ key: null }` to stop | `guests`, `signer_distrusted`, `invalid_executor`, `executor_limit` (256) |
| `request` | a member | `{ request, deadlineMs }` | `guests`, `signer_distrusted`, `invalid_request` (form, or longer than 30 days), `executor_unknown`, `executor_distrusted`, `fuel_over` (above the executor's `maxFuel`), `deadline_passed`, `request_exists` (open or claimed), `request_limit` (64 open for each asker; 1,024 in all) |
| `claim`, `kind: 'execution'` | the request's executor | `{ kind, drvRef, outputRef, mode, output: ref, runtime }` | as now, and `request_not_found`, `not_the_executor`, `other_mode`, `late`, `claimed_already`, `units_over`, `request_refused` |
| `refuse` | the request's executor, before a claim and the deadline | `{ request, code }`, `code` one of `unreadable`, `other_run`, `incomplete`, `too_much`, `terms`, `busy` | `request_not_found`, `not_the_executor`, `request_refused`, `claimed_already`, `late`, `invalid_refusal` |
| `missing` | the request's asker, once, while the claim's time runs | `{ request }`: the output can't be had or opened | `request_not_found`, `not_a_party`, `not_claimed`, `asked_already`, `late` |
| `show` | the request's executor, after `missing`, in time | `{ request, output: ref }` | `request_not_found`, `not_the_executor`, `not_asked`, `late`, `invalid_output` |
| `open` | the request's asker or executor, while the request stands | `{ request, opening: ref }` | `request_not_found`, `not_a_party`, `invalid_opening` |
| `challenge` | as now | `recomputedOutput` in the same form | as now |

- **Deadline:** `request` asks `ctx.before(deadlineMs)`, which makes it a deadline of the topic, and `claim` asks it again. A request with neither claim nor refusal after that is late. Nothing has to write it: `query { kind: 'requests', state: 'late' }` tells.
- **Accepted** once `executionWindowMs` (config, 24 h) has passed since the claim with no challenge open. No entry. The claim can be challenged as long as it stands.
- **Content kept back.** An executor can claim the right bytes and deliver nothing, and time would run for them. `missing` gives them one more window to `show` it. If they don't, the claim is `withheld` and never accepted; nobody is distrusted for it, since nobody else can tell who is right. Once shown, the time to challenge starts anew. What doesn't open is challenged with `ff`.
- **Who is wrong** is never found by comparing two hashes. A challenge opens a dispute, the verifiers judge it, and the verdict has `basis: 'claimed'`.
- **No bond here.** What is at stake is the executor's name: after one refuted claim none of their others counts as accepted (`doubted`), however many are open.
- **Times need the final cut.** `late`, `withheld` and `accepted` are told by queries that bring `atMs`, the time up to which the domain is final. Without it they aren't told.
- **Room:** 256 execution claims for each executor, apart from their other claims. One whose window has passed makes room, with its request. Ended requests without a claim make room, the oldest first. A server with more than 256 runs a day gets a second topic.
- **Enough agree.** The own number `quorum` goes. The config has `verdict`, a rule read by `readDecidingRule` and counted by `decide()` of `authority/src/deciding.ts` (no imports, so it can be bundled as `votes.mjs` does), with one call for each output that was voted for. Under `kinds` the program keeps another rule for claims of a kind, so execution can have another one than builds. Default `{ need: 2 }`. Refused: any of these rules with `fewest(...) < 2`, and `voteMs`, since nothing counts by itself. Whatever the rule, one voice settles nothing. `people` are the verifiers in the lists, without the two parties. Who counts stays `eligibleVerifier`. Once `rule.ts` can be bundled, `of` of an `Enough` takes its place.
- Queries `executors`, `request`, `requests`. Events `$builders.served`, `.requested`, `.refused`, `.opened`, `.missing`, `.shown`, and `.claimed` as now.
- On a **private domain** the request and its claim are as private as all of the domain. The work is sealed all the same: the domain's members aren't all meant.

## 5. Who posts what, when

### 5.1 Unpaid

| | Who | Posts | Content that the entry declares |
|---|---|---|---|
| 0 | executor | `serve` | |
| 1 | asker | `request` | the box, or the work |
| 2 | executor, once it sees it | runs, then `claim`; or `refuse` | the output |
| 3 | asker | nothing; opens the output and checks it with a coin | |
| 3a | asker, if the output can't be had or opened | `missing`; the executor then has to `show` it in time | the output again |
| 4 | anybody who got something else | `challenge`; asker or executor `open` if it is sealed | the opening |
| 5 | verifiers | `vote` | |

A declared content is at the service before the entry counts, so nobody can ask for work that isn't there.

### 5.2 Paid

| | Who | Posts | Content that the entry declares |
|---|---|---|---|
| 1 | buyer | `ask`, with the hash of a secret `coin` | the box, or the work |
| 2 | executor, once the ask is final | runs, then `claim`: only a hash of what it claims | |
| 3 | buyer, once the claim is final | `toss`: the coin. It says whether peers check, and which | |
| 4 | executor, if they do | `open` for those drawn | the opening |
| 5 | each of them | runs, then `report`: again only a hash | |
| 6 | executor, when all have reported, or nobody was drawn | `show`: what it claimed | the output |
| 7 | each of them | `show` | |
| 8 | the judges, only if somebody differs | run it, and record it in their account (`recordResult`) | |
| 9 | anybody; kit and executor do it by themselves | `settle` | |

Each step has its time. Without a draw the buyer waits two entries longer for the output than without this, and with one as long as the check takes.

### 5.3 Who checks, and why it pays

**Unpaid** (`$builders`): the asker's device runs the request again with probability `--check` (0.02 unless said otherwise), by its own coin after the claim. `chronolog serve --checker` does it for public requests. Nobody is paid.

**Paid: drawn peers.** Executors who offer `checks: true` stand in a list. The buyer chooses in the `ask`: `chanceBps`, and `peers` from 0 to 3.

- **The coin.** `d = sha256('chronolog-ledger/compute/draw/v1' ‖ 0 ‖ job ‖ coin ‖ the claim's hash)`. The buyer fixed its part with the ask, the executor its own with the claim. So the executor can't know when it claims whether it will be checked. The first 8 bytes modulo 10,000 under `chanceBps`: a check. The next 8 bytes modulo the length of the list: where to begin. From there the next `peers` are taken that are not the executor, the buyer, barred, or short of free bond for the stake, looking at no more than 16.
- **A buyer who tosses late or never** is not checked for, and the pay for checks goes to the executor. The executor learns this only after its claim, so the threat stands. A buyer who sees the outcome and keeps it back gives up their own check and saves nothing. Steering to a friend gains nothing either, since judges decide. A device that is mostly off weakens the threat by as much.
- **Not presence.** Spec 10's seed would do without the buyer. It needs the seed in the question that programs get, and a wait for the second period after the claim, one to two hours. Worth it for standing tasks (phase 2), whose owner is away.

**Nobody can copy.** `claim` and `report` are hashes (`sha256('chronolog-ledger/compute/said/v1' ‖ 0 ‖ job ‖ who ‖ the 40 bytes ‖ output, 32 bytes, of a report zeros ‖ 32 random bytes)`), and claim and output are shown after the reports. So whoever has not run it has nothing to say, and **forced errors aren't needed**. What stays: an executor may *tell* a drawn friend. Friends count as not checking (`h` below).

**What they get to work with.** The public work, or an opening to their key, within `openMs`. No opening: the claim is lost as if it were wrong. Whoever gets one that doesn't open says so with 40 bytes `ee`. Since nobody can prove that to the contract, the judges run it, are paid with that checker's pay, and the checker gets its stake back and nothing else. So a false `ee` earns nothing, and a bad opening hides no wrong claim.

**Delivery is checked too.** The output is there once the executor has shown. Each peer opens it before it shows its own report and says `delivered`. A right claim with an output that can't be had or opened counts as differing, and the judges then record `ff`.

**What it costs in privacy.** A drawn peer **reads the input in plaintext**, as the executor does. Nobody can make them forget it, and nobody would notice if they passed it on. So for a sealed request there is no default: the kit and the command refuse until the asker said `peers`, and show before sealing: "the executor reads this. With chance 10 %, 2 more out of 40, whom you don't choose, read it too. In a dispute the 3 judges do." `peers: 0` means: only my own device checks. A public request has 1 peer at 10 % unless said otherwise.

**Who judges.** If all drawn show what the executor claimed, nobody: it is settled. If one differs, the members of the market's `checkers` account run it, `m` of `n` have to agree, and the contract reads their note. Each whose 40 bytes differ from the note pays `judgeFee` into their account. So judges are paid for work and only by whoever was wrong. Later a proof of the run that the contract checks by itself can come before them (`PRIVATE_COMPUTE_PROOFS.md` §5.3).

**The sums** (calculated). A job pays 100 and costs 60 to run. Pay for a check 100 (`checkPayBps` 10,000 of the most the job can cost), `judgeFee` 200, so a peer's stake is 300. The executor's bond for this job is 800, and a quarter of what is left after the judges goes to who found it.

| A drawn peer | If the claim is right | If it is wrong |
|---|---|---|
| runs it and says what came out | +40 | +40, and 150 more: **+190** |
| says something without running | −300 | −300 |
| doesn't answer | −30 (`missBps` of the stake), no pay | −30 |
| lies to harm the executor | −360 | |

With sleeping judges each drawn peer is paid all the same and gets the stake back. Saying nonsense then pays 100, so nonsense is worse than work (+40) as long as the judges answer at least 15 times in 100.

| The executor | |
|---|---|
| honest, all agree, or not drawn | +40, as without checks |
| honest, a peer lies, judges answer | +140: pay, and the rest of the liar's stake |
| honest, a peer lies *and* the judges sleep | −60: no pay, but no bond lost either. The one case in which an honest one loses |
| doesn't run it and makes something up | +100 if nobody looks, −800 if somebody does |

Cheating pays less than working if `bond > (60 − 100·s) / s`, where `s = chance · h · r`: `h` is the share of drawn peers who are honest and awake, `r` how often the buyer tosses. With `h` = 0.72 (a fifth are friends, a tenth are away) and `r` = 1:

| Chance | Bond has to be over | The buyer pays for checks, on average |
|---|---|---|
| 25 % | 233 | 25 % more |
| 10 % | 733 | 10 % more |
| 2 % | 4,067 | 2 % more |

The bond is locked for each job by itself, so many cheats at once don't share one. These numbers reckon with what one saves by not computing. Where a wrong answer is worth more than the job, chance and bond have to follow that, and the kit says so.

**Others may still challenge** once the claim is shown and nobody was drawn: the buyer, who has the output, or anybody for a public request. They need a bond, since nobody picked them, and lose it if the judges sleep. Drawn peers have neither trouble.

## 6. Paid: the contract `compute`

Rewritten in place (`crates/contracts/compute`, `compute_sla`), so that build, proofs and hashes keep their places. Amounts are whole numbers; a unit is one of fuel, and **prices are for 10^9 units**, since a price for 1,000 would be too coarse for any currency.

**Opening** (`market`): `asset`, `checkers` (an account; its members are the judges), the times `takeMs`, `tossMs`, `openMs`, `showMs`, `windowMs`, `verdictMs` (all > 0), `finderBps` (≤ 10,000), `checkPayBps`, `judgeFee`, `challengeBondBps` (≥ 10,000), `bondBps`, `missBps` (≤ 10,000), `maxSlashes` (≥ 1). For a check a peer has as long as the executor had: from ask to deadline.

**State:** `exec/<id>` `{ bond, locked, longestMs, leastPrice, slot, completed, checked, late, missed, slashes, sinceMs }`; `peer/<slot>` who checks, without gaps (the last one moves into a place that gets free), and `peers` how many; `kem/<id>` the 1,184 bytes, in a row of its own so that settling doesn't read it; `buyer/<id>` how many jobs they asked for; `job/<job id>`.

**Job id** as now: a hash of market, buyer and the buyer's next number. A name never comes again, so an old verdict never meets a new job. The checkers' note is therefore `result/<base64 of the job id>`, not of the request.

| Operation | Who | Input | Does | Refused with |
|---|---|---|---|---|
| `offer` | executor | `{ executor, key, bond, longestMs, leastPrice, checks }` | takes the bond, sets the offer, puts them on the list or takes them off. A judge publishes its key with `bond: 0, longestMs: 0` | 2, 3, 5, 7 (leaves the list while drawn) |
| `withdraw` | executor | `{ executor, amount }` | pays free bond out | 2, 3, 4, 6 |
| `ask` | buyer | `{ buyer, number, request, work, executor, maxUnits, price, escrow, deadlineMs, lateMs, lateBps, chanceBps, peers, coin: hash, wait }`, `wait` 0: window, 1: judges always | takes the escrow and `peers` times the pay for a check; locks the executor's bond, at least `bond_required(escrow, effective_bond_bps)` and `judgeFee` | 2, 3, 4, 5, 6, 10, 11, 12 |
| `refuse` | executor, open job, within `takeMs` | `{ job, code }` | all back, bond free, job gone. No fault | 3, 4, 7, 9 |
| `claim` | executor, open job, before the deadline | `{ job, said: hash }` | keeps it, and the time | 3, 4, 7, 9 |
| `toss` | anybody with the coin, claimed job, within `tossMs` | `{ job, coin }` | works out the draw. Not drawn, or nobody fit: the pay for checks goes back to the buyer. Drawn: locks each one's stake, which is the pay for a check and `judgeFee` | 2, 4, 7, 9 |
| `open` | buyer or executor | `{ job, party, opening }` | keeps one of each | 3, 4 |
| `report` | a drawn peer, in the time for a check | `{ job, peer, said: hash }` | keeps it | 3, 4, 7, 9 |
| `show` | executor: once all reported or their time is over, or nobody is drawn, within `showMs`. Peers: within `showMs` after that | `{ job, who, result, units, output, nonce }`, a peer `delivered` in place of `output` | compares it with the hash | 2 (other hash; an executor's `ff` or `ee`), 3, 4, 7, 8, 9, 10 (`units > maxUnits`) |
| `challenge` | anybody but the executor, shown job where nobody was drawn, within `windowMs` | `{ job, challenger }` | takes the larger of `bond_required(escrow, challengeBondBps)` and `judgeFee` | 3, 4, 7, 9 |
| `settle` | anybody | `{ job }` | below | 1, 4, 8 |

Codes: 1 not named, 2 malformed, 3 not authorized, 4 not found, 5 barred, 6 not enough bond, 7 wrong state, 8 too early, 9 too late, 10 bill, 11 not offered (longer than `longestMs`, or under the least price), 12 out of turn. Barred is who has `maxSlashes`; they can still claim, settle and withdraw.

**`settle`, the one end.** Where judges have to say something it reads their note, and an entry that doesn't name that row is refused (1). So nobody can settle and leave a verdict out. Lost bond is divided so: `judgeFee` to the judges' account if they recorded anything, of the rest `finderBps` to the peers who were right (equally), or to the challenger, and what is left to the buyer.

| Job | When | Escrow | Executor's bond | Peers, or challenger |
|---|---|---|---|---|
| open | deadline passed | to the buyer | `missBps` of it to the buyer, the rest free; `missed + 1` | pay for checks back to the buyer |
| claimed, no toss | the executor has shown, `windowMs` passed | bill, less for lateness, to the executor; rest to the buyer | free; `completed + 1` | pay for checks to the executor |
| shown, nobody drawn, no challenge | `windowMs` passed | the same | the same | – |
| all who were drawn showed the same as the executor, and `delivered` | at once | the same | the same, `checked + 1` | each its pay and stake |
| not opened for those drawn, or not shown | that time passed | to the buyer | lost, as above; `slashes + 1` | each its pay and stake |
| somebody differs, or a challenge, or `wait` 1: the note is the claim | note there | as if agreed | free; `completed + 1`, `checked + 1` | who differs loses stake or challenge bond: `judgeFee` to the judges, the rest to the executor |
| the same: the note is something else | note there | to the buyer | lost; `slashes + 1` | who agrees with the note: pay, stake, and the finder's part. Who doesn't: loses the stake |
| the same: no note | `verdictMs` passed | to the buyer | free, no fault | drawn peers: pay and stake. Challenger's bond: to the executor |

A drawn peer who doesn't report or show loses `missBps` of the stake to the buyer, and its pay goes back to the buyer. If nobody of those drawn answers, the job goes on as one where nobody was drawn. Who said `ee` always gets its stake back, and its pay goes to the judges.

**An output that nobody can get, where nobody was drawn.** Drawn peers look at the delivery. Without a draw only the buyer does, and the contract can't look whether the content is there: the window runs, and the executor is paid for a right claim that nobody can read. The buyer then has `challenge`, with a bond that is lost if the judges sleep. Package E settles this as §4 does: a question by the buyer, without a bond, once, within `windowMs`; the executor shows the content again within `showMs`, after which the window starts anew; and a question without an answer ends the job as one that wasn't shown.

**Why silence ends so.** Today it pays the provider, so whoever can keep the arbitrator quiet is paid for anything. Now nobody earns from the escrow by silence, and judges earn only by speaking. A buyer can't use that either: a challenge costs them at least the escrow. With `wait: 1` the executor bears that risk; one that doesn't want it refuses.

**The table is one function.** `end(job, answers, note, now) → Option<End>` in `compute_sla`, without state, strings or I/O (`answers`: at most three, each same, other, not delivered, `ee` or none), where `End` has the sums for buyer, executor, each peer, challenger and judges, what of the bond is lost and what is free, and which counter rises. `draw(d, chanceBps, peers) → Option<place>` says who is checked. `next(phase, operation, times) → Result<phase, code>` beside it says which operation may follow which. `compute` only reads rows, asks who speaks, calls the two and pays. So what is proved is what runs.

**Laws** (`compute_sla/proof`, in Lean over the Rust, by Aeneas):

| Law | |
|---|---|
| `share_says`, `late_says`, `bond_says`, `slash_says`, `lock_says`, `withdraw_says` | stay |
| `bill_says` | its divisor becomes 10^9 |
| `miss_says`, new: `miss_split(locked, escrow, bps) → (buyer, freed)` | sums to `locked + escrow`; the executor loses at most `locked` |
| `reputation_says`, `known_le`, `known_worse` | of `completed, late, missed, slashes`: a missed job counts as one tried and not good |
| `ratchet_says` | of slashes alone |
| `end_keeps`, new | what everybody gets, and what is lost and freed, sums to escrow, pay for checks, locked bond, stakes and challenge bond |
| `end_wrong`, new | with a note other than the claim the executor gets nothing of the escrow |
| `end_silent`, new | judges needed and no note: the executor gets nothing of the escrow, and loses nothing |
| `end_checker`, new | a drawn peer who shows what the note says gets its whole pay and stake, whatever the others say; so does any who showed something, if no note comes |
| `end_lazy`, new | with a note, a peer who showed anything else but `ee` gets nothing and loses the stake; `ee` gets no pay |
| `draw_says`, new | of 10,000 remainders exactly `chanceBps` are drawn, and the place lies in the list |
| `cheat_says`, new | for whole numbers, with `s` as counted cases: under the inequality of §5.3 cheating pays less than working, for any number of jobs side by side |
| `end_honest`, new | with a note equal to the claim the executor gets the bill less lateness, and loses no bond |
| `end_comes`, new | for every job there is a time, worked out from its row, from which `end` never says "too early". No money is stuck |
| `end_buyer`, new | a buyer who challenges and then meets silence has no more than if they had paid the whole escrow |
| `next_once`, new | no operation leads out of an ended job; a claim is taken once |

### 6.1 Where each lost ability goes

| Lost | Now |
|---|---|
| tier 1, paid on a zk receipt the arbitrator signed | checkers look at the proof and record the 40 bytes; `settle` at once |
| tier 2, an enclave's attestation the arbitrator signed | the same, if the checkers take it. Attestation is classical cryptography: whether checkers may go by it is decision 4 of the design |
| tier 3 | `wait: 0` |
| the arbitrator's verdict | the note of `m` of `n` checkers. An account of one is the old arbitrator, for who wants one |
| fingerprint audits | an auditor asks like anybody, and a wrong answer is a slash. For model calls, which don't repeat to the byte, there is **nothing** until phase 2: a loss until then |
| suspension after failed audits | `maxSlashes` |
| `tokensUsed`, `totalTokensServed` | units; the total can be added up from the log |
| model and prompt digests in the job | the request names the program and its input |
| agent `Subtask` | stays until the agent is rebuilt on powers (package G). A task judged by a verifier and not by a run is an `ask` with `wait: 1`, in a market whose checkers are those verifiers, who record the delivery they accept |
| `jobs` | stays |

## 7. On the server and at the asker's

```text
chronolog serve --executor --session host.mjs [--max-fuel N] [--parallel N] [--memory MB] [--no-checks]
chronolog serve --checker  --session host.mjs [--part 0.02]
chronolog run ./score.wasm [args…] [--in file] [--fuel N] [--out file]                      here
chronolog run ./score.wasm [args…] --on <executor> --session host.mjs [--within 1h]
                                    [--check 0.02] [--peers N --chance 0.1] [--public] [--out file]      there
```

- `--on` seals. `--public` doesn't, and is refused on a private domain. Before sealing the command shows that `<executor>` will read the input, and who could in a dispute. In a paid market it also shows how many drawn peers may read it and with what chance, and refuses a sealed request without `--peers`, 0 included. `chronolog run` tells `export` and `check` from a program as it does now: a program is a path, or a package's name.
- **The executor** watches the desk (below), fetches the box, checks §3.3 and the terms (`maxUnits = maxFuel`, price, time), and runs. If it fails it refuses with the code. An entry for the same request is never claimed twice: after a crash it reads the desk first.
- **Strangers' programs run in a process of their own,** without the keys, the session or the environment: Node's `--permission`, a limit on memory, one job each, the work in and the output out by messages. The program has no network, because `rerun` gives it none. A run that needs rows of another log or a receipt has them in its record.
- The executor's ML-KEM key is made for this and kept in the session's store. It is not the device's wrap key: that one opens key groups. A new key means another `serve`; old seeds are kept until the last deadline has passed, then erased.

**The desk** is the one interface between places and executors (in package A, types only):

```ts
export interface RunAsk {
  readonly place: string, readonly id: string          // request id, or job id
  readonly request: RunRequest, readonly deadlineMs: number
  readonly pays?: { readonly maxUnits: bigint, readonly price: bigint }
}
export interface RunDesk {
  offer(key: Uint8Array, maxFuel: number): Promise<void>
  /** Those to me that are open and final enough to begin. */
  asks(signal: AbortSignal): AsyncIterable<RunAsk>
  content(ref: string): Promise<Uint8Array | null>
  claim(ask: RunAsk, said: Uint8Array, output: Uint8Array): Promise<void>
  refuse(ask: RunAsk, code: RunRefusal): Promise<void>
}
```

A place with drawn peers has a second one. An executor offers to check unless told not to, with what it has locked already: otherwise there are no peers to draw.

```ts
export interface RunCheckDesk {
  /** Those for which I am drawn. `opening` is null for a public request. */
  checks(signal: AbortSignal): AsyncIterable<RunAsk & { readonly opening: Uint8Array | null, readonly untilMs: number }>
  /** The 40 bytes, or `null`: the opening doesn't open. Hides them, and shows them when it is time, with whether the output is the one they stand for. */
  report(ask: RunAsk, said: Uint8Array | null, delivered: (output: Uint8Array | null) => Promise<boolean>): Promise<void>
}
```

Hiding, showing, tossing and opening are the desk's work, so the executor's loop has the same four calls everywhere. The random bytes are derived from a secret of the device and the job, so that a crash between `claim` and `show` loses nothing.

In a ledger's `ask` the request itself is content, and its id and `work` stand in the input; the desk checks that they fit.

**From the relay** (`packages/relay`, built by others) phase 1 needs one thing: a `fetch` in the form `(input, init?) => Promise<Response>` that the session's host is given in place of the usual one (`CliOwner.fetchFn`, `openSession`). Entries and content go through it. Nothing waits for it: without it the service sees the address.

## 8. Work packages

"Owns" is meant exactly: nobody else in this plan edits these files. `CHANGELOG.md`, version numbers, pins and lockfiles belong to whoever releases (R).

### For everybody

- Don't touch: `packages/authority`, `packages/peer-session`, `rust/core/{rights,grants,bound-code}`, `packages/pack/src/agentic-upgrade.ts`, std `votes.mjs` and `upgrade-planner.mjs`. If one seems necessary, ask the coordinator.
- **Proofs are part of the package,** not work for afterwards. Under "Proved" stands which property is held by what. Each rule is also taken out once, and its check must then fail; for models that variant is kept as a configuration of its own.
- Commit by path, never `git add -A`.
- Chronolog's typecheck is red for some hours (rights session). Run the tests of your own package, and the typecheck once it is green.
- `chronolog-ledger` is another session's until 0.17.0 is released. Plan against that `main`.

### A. Formats and desk — now, no collision

- **Owns** (chronolog): `packages/derivations/src/runs.ts`, `runs.test.ts`, `runs.vectors.json`, `packages/derivations/package.json` (export `./runs`, dependencies `@chronolog/crypto` and, for `canonicalJson`, `@chronolog/protocol`), `packages/derivations/README.md`, `specs/crypto/sealed_run.pv` (its controls are edits that `verify-crypto.ts` makes to a copy, as for the other models), `specs/crypto/README.md`, `tools/verify-crypto.ts`, the `@chronolog/derivations/runs` lines of `tsconfig.base.json`, and its entry in `pnpm-lock.yaml`.
- **Uses** `hkdfSha256`, `mlkemSealBase`, `mlkemOpenBase` and AES-GCM of `@chronolog/crypto`, `canonicalJson`. No new npm package, so nobody has to set one up.
- **Gives** `readRunRequest`, `runRequestId`, `runDraftId`, `runCommitment`, `sealWork`, `openWork`, `openWorkWith(key)`, `sealOutput`, `openOutput`, `makeOpening`, `readOpening`, `saidOf(salt, resultOfRun, units)`, the work's form, the types of §7. For drawn peers only the type `RunCheckDesk` is added: **no format changes.** The run id is given to it, since `runIdOf` is in Chronolog OS.

  ```ts
  sealWork(work, runId, { maxFuel, runs }, executorKey)             → { key, salt, draft, box }
  runRequest(draft, ref)                                            → RunRequest
  openWork(request, content, secretKey, runIdOf)                    → { key, salt, work }     key null if public
  openWorkWith(key | null, request, content, runIdOf)               → the same
  sealOutput(key | null, requestId, { output, nodes })              → bytes
  openOutput(key | null, requestId, content)                        → { format, output, nodes }
  makeOpening(requestId, key, [{ to, key }])                        → bytes
  readOpening(opening, requestId, to, secretKey)                    → key, or null if it counts as none
  encodeRunWork(work), readRunWork(bytes), runSalt(key | null), unitsOf(output, maxFuel), saidUndelivered()
  ```

  Sealing and opening are asynchronous. `runIdOf(record: unknown)` has to read the record as well: `record => runIdOf(readRunRecord(record))`. What is refused is a `RunFormatError` whose `code` is `unreadable` or `other_run` where an executor refuses with it. A fault of the device is a `HostFaultError`, and no reason to refuse.
- **Proved,** in ProVerif (`sealed_run.pv`), with a service, an asker and other executors that may all lie:
  - work and output stay secret from everybody but the asker, the executor and who got an opening;
  - whoever guesses the input can't confirm it from request, claim and boxes (as a weak secret). Control: without the salt it must fail;
  - a box opens under its own request alone; executor and checkers who both accept have the same run and key. AES-GCM is modelled as what it is, *not* bound to its key. Controls: without the commitment, and without the draft id in the box, it must fail. A fourth gives an opening to anybody who asks, and then secrecy must fail;
  - not shown: the units are left out of the model (§3.7), and that two inputs of one length look alike is a test here and no proof.
- **A second reading:** the vectors are checked by a reader of §3 written from this document on `node:crypto`, sharing nothing with `runs.ts`. Only the KEM is the same code.
- **Tests:** vectors with fixed randomness; each changed byte of a box refused; a box under another request; two keys for one box (fails at the commitment); an opening for another checker; another order of JSON keys gives the same id; no eager Node import. A box that really opens under two keys isn't built in a test: the test gives one of its two readers a key other than the one committed to, and the model has the whole attack.

### B. `$builders` — now (free since 1f33d8dd3)

- **Owns** (chronolog): `packages/derivations/src/execution-rules.ts`, `execution-rules.test.ts`, `specs/tla/RunRequests*`, `packages/verify/src/tla-specs.test.ts`, `packages/verify/src/run-requests.property.test.ts`, `docs/VERIFICATION.md`, `packages/materializer/src/std/programs/shared/execution.mjs`, `programs/builders.mjs`, its line in `programs/manifest.ts` (release 9), `std/text/builders.generated.ts`, the builders' lines of `std-programs.generated.ts` and of `protocol/src/std-program-refs.generated.ts`, `std/builders.test.ts`, `std/builders-execution.test.ts`, `docs/DERIVATIONS.md`, `docs/PACKAGES_AND_DERIVATIONS.md`, the two stale lines of `docs/WASI_PROCESSES.md` and `docs/PROC_HTTP.md`.
- **Careful:** `pnpm std:generate` also rewrites votes and upgrade-planner from their half-done state. Leave those two texts and their lines out of the commit.
- **Uses** `deciding.ts` (`readDecidingRule`, `decide`, `fewest`); A's `runRequestId`, for the request id.
- **Gives** the actions and queries of §4. **Drawn peers change nothing here.**
- **Proved,** by a model that runs `execution-rules.ts` itself, as the ledger's `formal/tla/Wake.tla.ts` does (two executors, two askers, entries in any order, dates set back, voters closing late):
  - a claim counts only from the named executor, in the request's mode, before the deadline, once;
  - a request ends in one way: claimed, refused or late; late only when no claim can count any more;
  - no party to a dispute, and no single key, settles it;
  - room is never made by dropping a claim whose window is open;
  - nothing is accepted before its time is over, or with a question or a dispute open; silence after a question never counts for the executor.

  Controls leave each rule out. If Chronolog's engine doesn't take models in TypeScript yet, adding that is part of B: it then serves every other program too. Else the model is written in TLA+, and `run-requests.property.test.ts` holds its steps to those of the functions.
- **Compared:** the property test runs the real program in the sandbox on random sequences against a small second writing of §4.
- **If** the overall plan brings LemmaScript to Chronolog, `execution-rules.ts` is the first file for it: no loops over state, integers only.
- **Tests:** each refusal; claim on the last moment before the deadline and at it; an entry dated back after the domain closed; a claim of another than the executor; refuted, upheld, both refuted for execution; `verdict` with another rule for `execution`; a claim of `ff`; no config under two voices; 256 claims and room after the window; fold in parallel and from a checkpoint gives the same state. Look whether `specs/tla/DerivedCommands.tla` speaks of what changed.

### C. Running a request — now, against A's types

- **Owns** (chronolog-os): `packages/wasm-os/src/run-work.ts`, `run-sandbox.ts`, `run-sandbox-child.ts`, `executor.ts`, `executor-step.ts`, `verification/tla/RunExecutor*`, `scripts/verify-models.ts`, `tests/run-work.test.ts`, `tests/executor.test.ts`.
- **Uses** `rerun`, `resultOfRun`, `runIdOf` of `run-record.ts`, unchanged; a desk in memory for its tests.
- **Gives** `workOf(program, args, input, limits)` and its nodes without running it; `runWork`; `executor(desk, options)`; `checker(desk, options)` for a `RunCheckDesk`, which runs in the same sandbox and under the same limits; `evaluateRequests(find, seed)`, which answers 40 bytes or null, for the ledger's `checkProcessResult`.
- **Proved,** by a model over `executor-step.ts`, a pure `step(state, event) → [state, effects]` that the loop only carries out (crash at every point, lost and repeated answers, the clock past the deadline):
  - never two different claims for one ask, and none after it was refused;
  - a claim only for what the sandbox gave for that very request;
  - work begins only when the ask is final; each ask is at last claimed, refused or past its time;
  - a checker reports only what it ran itself, and says `null` only where the opening gives no work. What it can't run for another reason it leaves unanswered.
- **Compared:** the same runs on Node, in the child and in a browser worker, and the native runner where it does such a run, give the same 40 bytes.
- **Tests:** the same 40 bytes here, in the child and through the box; a program that fails, is rejected, runs out of fuel, asks for memory; missing content is refused with `incomplete` and never claimed; a crash between run and claim; the child can't read the host's files or environment; an output that wasn't delivered gives `ff`.

### D. The commands and the desk of `$builders` — after A; its end-to-end test after B and C

- **Owns** (chronolog-os): `packages/wasm-os/src/cli.ts`, `builders-desk.ts`, `run-on.ts`, `packages/wasm-os/package.json` (exports), `tests/run-on.test.ts`, `docs/VERIFIABLE_COMPUTING.md`.
- **Held by test, not proved:** two inputs of one length leave entries, rows and blobs of the same shapes and sizes, but for fuel and output size (§3.7). Before anything is sealed the command has shown who can read it, also when `--yes` is given.
- **Tests:** two sessions and one service: ask, run, fetch the output; a server that lies is caught with `--check 1` and distrusted after two votes; asker restarts before the output comes; `--public` on a private domain refused; `run export` and `run check` as before. Rows, outputs and work of a sealed run are searched for the input's bytes: none may be found.

### R1. Release of Chronolog, then the pin in chronolog-os

After A and B, with typecheck green again. Until then C and D try A with `node tools/local.ts ../chronolog-os`, and commit no pin.

### E. The contract — after the ledger's 0.17.0

- **Owns** (chronolog-ledger): `crates/contracts/compute/**`, `crates/contracts/compute_sla/**` (proof too), `formal/tla/ComputeMarket*`, its entry in `TLC_MODELS` of `scripts/check-all.ts`, the line of `contract/compute.wasm` in `crates/modules.sha256`, `docs/specs/23-VERIFIED-COMPUTE.md`, the compute rows of `docs/specs/00`, `04`, `18`, and row 23 of `README.md`.
- **Gives** §6. Its codecs are this document's tables until the code is there.
- **Proved:** the laws of §6 in Lean. Above them the model `ComputeMarket.tla`, for what goes over several jobs and entries, checked by TLC and TLA-ts: buyer, executor, challenger and checkers may each lie, sleep or work together, as long as fewer checkers lie than the account needs.
  - The locks of open jobs add up to `locked`, which never exceeds `bond`, whatever is withdrawn between.
  - Who did the work and answers in time is paid, unless the checkers sleep.
  - No verdict meets another job than its own.
  - Every job ends, if somebody settles.
  - Whether a job is checked is open until its claim is final, and no peer can learn the claim or another's report before its own is fixed.
  - Who was drawn and is honest loses nothing, whatever buyer, executor, other peers and judges do; an honest executor loses no bond.

  Must fail: a job id by request instead of by number; `settle` that need not name the note; silence that pays; a challenge bond below the escrow; a coin known before the claim; a claim shown before the reports; no penalty for a missing opening; peers who don't look at the delivery.
- **Order:** `compute_sla` with its laws first, then `compute`. It is about half more than the contract without drawn peers.
- **Tests:** in Rust each row of the settle table and each code; lists of 0, 1, 2 and 40 peers, one leaving in between; money in equals money out in random sequences of operations, with a check that `locked ≤ bond` and that open jobs' locks add up to `locked`; `scripts/contracts.sh prove`.

### F. Kit and runtime — side by side with E, landing in one commit with it

- **Owns:** `packages/kit/src/compute.ts`, `compute.test.ts`, `sums.ts` with `formal/dafny/packages/kit/src/sums.dfy` and `.dfy.gen`, `packages/runtime/src/compute-desk.ts`, `compute-desk.test.ts`, `conformance/compute-market.test.ts`, `packages/runtime/src/index.ts`, `packages/runtime/src/ledger-session.ts`, `packages/runtime/package.json`, `examples/autonomous-economy-demo/**`, the compute passages of `docs/specs/22` (G has that file later).
- **Uses** the contract's module, `recordResult` and `ResultChecker` as they are (`run` = job id), A's types (so the pin of R1), and an evaluator that is passed in.
- **Change in `ledger-session.ts`:** `submit` takes further `content` that the entry declares. Now it declares only programs, so box and output would have no place. Whoever finds 0.17.0 has this already drops it.
- **Proved,** by LemmaScript and Dafny over the TypeScript that shows people the sums: `bondRequired`, `reputation`, and new `bill` and `missSplit`, each with the law that Lean has for the Rust.
- **Compared:** `conformance/compute-market.test.ts` runs random jobs through the module, the Rust built for this machine and the functions of the kit. It joins `VECTOR_SUITES`; that line in `check-all.ts` is E's.
- **The desk** also keeps the coin and tosses once the claim is final, opens for those drawn, hides and shows, and is a `RunCheckDesk`. The kit has one function that turns `peers`, `chanceBps` and the list into the sentence of §5.3, with the numbers by LemmaScript; `ask` for a sealed request takes no call without `peers`.
- **Gives** plans `offer`, `ask`, … `settle` (which names the note by itself), the desk of a ledger, `reputation` and `bondRequired` in Dafny as in Lean.
- **Tests:** the desk with a scripted executor, and a crash before and after each entry; contract and kit on the scenarios of E; slash with and without a challenger; silence; settling without naming the note is refused; the demo runs. Then `pnpm check:all`.

### G. The agent's `Subtask` — later

Waits for E, F **and** the rebuilding of `agent` on powers (docs/POWERS.md §12), or it is done twice. To settle first: an `ask` takes money into the market's topic, while the agent's `spend` pays an account. So the agent needs a way to be a buyer, within its limits. What must hold as before: the posting counts against the period and the reserve, and a task in progress is paid even while the treasury is frozen (so it is, once the escrow lies with the market). Owns then: `crates/contracts/{agent,runway}/**`, `packages/kit/src/agent*.ts`, `formal/tla/AgentRunway*`, `formal/pay/AgentControl.lean`, specs 22 and 29. What `RunwayProof.lean` and `AgentRunway.tla` say of promised money has to be said again of money that lies with a market.

### H. All of it once — last

Owns `chronolog-ledger/examples/paid-run/**`. Its entries are also played against `ComputeMarket.tla`, so that the model is held to what really happens. A real program through `chronolog serve --executor`, paid in a ledger, once honest, once with a lying executor that a drawn peer finds, once with a lying peer, once with judges asleep. After R2 (a release of chronolog-os) and F.

### Order

```text
now          A     B     C (against A's types)
             └──┬──┘     │
after A         │        D
             R1 ┴────────┴── R2
after 0.17.0    E + F (F needs R1) ── H
after powers                          G
```

| Where it could collide | With whom |
|---|---|
| B: generated texts and lists of std programs | rights session: see "careful" |
| A: `tsconfig.base.json`, `pnpm-lock.yaml` | any session that adds a package, `packages/relay` above all. One small commit |
| B: `docs/VERIFICATION.md`, `tla-specs.test.ts` | the rights session and the keyholder work add models there. Small commits |
| E: `TLC_MODELS`, `modules.sha256` | every session of the ledger that adds a model or changes a contract |
| R1 | the rights session's red typecheck; the relay's release |
| E, F | the session of 0.17.0. F's `ledger-session.ts` is the likeliest |

## 9. For the owner

1. **Who the checkers of a market are** (the L1's above all), and how many of them agree. Together they can take a bond, as the arbitrator could alone. The account's rule decides it; the code needs no default. Proposed: the kit opens markets with three people, two of whom agree, and lets who opens one choose.
2. **That silence of the judges pays the executor nothing** (§6). It is the one case in which an honest executor can lose its work.
3. **That model calls are not covered by the paid market until phase 2** (§6.1), or that E waits for a second kind of verdict.
4. **Chance and bond that a market begins with.** Proposed: 10 % and 8 times the escrow, one peer. And that a sealed job asks each time whether strangers may be drawn to read it, with no default.

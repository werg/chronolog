# Batch programs

A batch program is a WebAssembly module whose state lies in trees, one for each topic. The program keeps nothing of them: it is called with one fact, asks its
runner for what it wants to know and says what is to change ([The words](#the-words)). The runner takes the roots of some topics and a batch of facts. It
gives their new roots, one outcome for each fact and the nodes that are new. It is for programs whose rules are too much work for a reducer in JavaScript,
such as a ledger.

The code is in `packages/materializer/src`, unless a path says otherwise:

| File | What it holds |
|---|---|
| `batch-types.ts` | What callers see: `BatchProgram`, the errors, what is recorded |
| `batch-program.ts` | The runner: `loadBatchProgram`, the batches, the limits, evidence |
| `batch-words.ts` | The words that a program asks by, and what each costs |
| `batch-state.ts` | A topic's state in memory, and what the facts of a batch write to it |
| `batch-messages.ts` | The messages between host and module, in canonical CBOR |
| `state-node.ts` | How a node of a state lies in the content store. Described only there, and used for the trees of domains and pages too |
| `batch-machine.ts` | The instances of a module, each called under the meter and with the memory it was compiled with |
| `packages/peer-session/src/batch-config.ts` | What a binding and a question look like in a log |
| `packages/peer-session/src/batch-binding.ts` | A log's binding: what is missing is fetched, and the call goes on |
| `rust/batch-fixture` | The program of the tests. It pays, and it misbehaves in every way we know |

## What a caller does

```ts
const program = await loadBatchProgram(moduleHash, bytes, limits)
const { topics, nodes } = program.start(context, genesis, host)        // or { refused }
const bounds = program.bound(context, facts)                           // for each fact: fuel, the topics it uses, and how
const result = program.run(context, { topics, sinceMs, facts, bounds }, host)   // { states, outcomes, adds, nodes }
```

- **The program stores nothing.** The caller stores `nodes` and then records the states and the outcomes, or drops all three.
- **`each: true` also gives the states after each fact**: of the topics it wrote, and with `trace` of those it only added to as well. It costs more, since
  the nodes in between are made too. A caller that settles by batches does not need it.
- **A refused fact may change a state.** A ledger takes its fee. `program:work_limit` changes nothing but what an `admit` had written before ([Programs below a program](#programs-below-a-program)).
- **Sign and compare only a state's `root`.** `top` says where this device finds the state. Two devices may have cut the same state into other nodes.
- **`atMs` is the time that counts.** Where a log orders in batches, that is the time of the batch for all its facts, never the date their author gave
  them. Otherwise an old date would revive what has run out. `sinceMs` is the `atMs` of the fact before the first one, whatever came of it. Time never
  goes back: if it does, the call throws `BatchFaultError` with `time`. That is all `sinceMs` is for. No outcome may depend on it: whoever judges a single
  step does not have it.
- **How facts are cut into batches changes nothing**: not a root, not an outcome. Nor does it matter whether an instance is warm or fresh.

## The words

A program imports these from the module `state`. A path is a topic's number and the steps from its root: the number of steps (4 bytes, the lowest first), then each with
its length (4) before it. A step is 1 and a text, 2 and bytes, or 3 and a whole number (8), and that of an [amount](#amounts) has a mark before it. A value is canonical CBOR. What a word answers beside its number is fetched with `answer`.

| Word | It says |
|---|---|
| `topic(name)` | The number of a topic for this call. It has to be one that `bound` named |
| `get(path)` | The whole value, or -1. Of a map with much in it, ask for the parts that you need |
| `soon(path)` | Nothing: the fact will ask for this. A device that lacks it fetches it together with whatever else it lacks |
| `has(path)`, `size(path)` | Whether something is there; how many things a map or list has, how many bytes a value |
| `list(path, most, after)` | The keys of a map in their order, 1,024 at most, those after `after` first |
| `set(path, value)`, `drop(path)` | Something stands there, or nothing. `drop` takes away a whole table of rows at once |
| `add(amount, n)` | `n` more is there |
| `at_most(amount, n)` | Whether that amount is `n` or less (nothing is 0), and nothing else about it: "there is room" |
| `move(from, to)` | All of one amount is added to another, in the same topic |
| `offer(path, value)` | A plain row where nobody looks what is there, for one that only one entry can make. If two make it, the greater bytes stay |
| `signed(by, message, signature)` | [Signatures](#signatures) |
| `ask(program, message, instructions)`, `verdict(module, message)` | [Asking another module](#asking-another-module) |
| `declared(hash)` | 1 if the fact's entry declares the content with this hash, else 0. A log orders an entry only once what it declares is there, so a program that writes the hash of something into a row asks this first: then whoever reads the row can have it. A program below hears the same as the one above |
| `zk_verify(proof, place, program, flags)` | What a run put out and how it ended, by a proof of it that the entry declares (its content's hash), or -1. `program` of zeros: any. `flags` 1: also a run that ended with another code than 0. A proof that goes by other proofs holds nowhere |
| `differ(path, most, after)` | Only for `changes`: the keys under which the two states differ |

- **What isn't at hand is never absent.** If a part of the tree is missing, the call ends at that word. Nothing that it had come to counts, not even a refusal. The runner
  fetches the whole path and makes the call again. So "nothing" is only ever said where the tree's nodes show it, for one name as for the whole range of a list. The
  same holds for `judge`: what the evidence doesn't show gives `short`, and no outcome.
- **Say first what you will ask for.** Each level of a tree that a device lacks is a trip over the network, and what is asked for one after the other is fetched one after the other. A fact that says `soon` for all its paths at the
  start needs only as many trips as its longest path has levels: 2 for a payment among 3,000 accounts, whose trees have a top and one level of parts below it.
- **The price says nothing of what a device has.** A word costs its steps, and its bytes and those of the answer (`PRICE` in `batch-words.ts`), in the same fuel as the program's
  instructions. A warm and a cold device come to the same answers, reasons and fuel.
- **Every call begins with the memory that the module was compiled with.** Whatever a program keeps is gone at the next one. A module that could keep something elsewhere (it writes
  a table, drops a segment) is refused when it is loaded.
- **The words are a thin shell.** Nothing forces them into the middle of a computation. A contract can be a pure function that gets what was asked for and answers with changes; only what calls
  it says `get` before and `set` after. If it needs to know more after a first look, it answers with the next question.
- **Each fact is a call of its own, and so is its `bound`.** Several in one call would let a program answer one by what it saw of another, and devices don't cut batches alike. A session
  asks for the bound of a payload once and remembers it, so a fact that runs again is one call.
- **A fact also pays for the evidence that its step may need,** if somebody elsewhere has to judge it: 125 instructions a byte, so no more than 80 bytes for each unit of fuel. What counts is the most it can take, whatever others keep beside its rows
  ([STATE_TREE.md](STATE_TREE.md) §8.7): 9,030 bytes for each step of a path that the program hasn't gone yet for this fact, be it in `admit`, `run` or `settle`, and what stands at its end; for a list both its ends, and 583 bytes and the name for each name. *Otherwise a program could cheaply
  make a step that is too large to be shown,* and whoever has to show it would be at fault. The topics come on top, at 9,300 bytes each, and whoever reads the bound knows how many there are. A step to a new row so costs 113 units,
  and with the usual `maxGuard` one fact can change some 6,000 rows. Queries pay none of this.
- **How much a fact may read follows from its bytes.** `bound` gives its `fuel` from them alone, and a name of a list costs 5,000 instructions besides its evidence, so it can be no more than 2 for each unit of
  fuel. A program that wants a smaller limit puts it into `most`.
- **Changes count together or not at all.** A program that refuses can still have written, such as a fee. One that fails, or needs more than its fuel, has written nothing.
- **A small stack and a simple allocator pay.** The memory that a module begins with is written anew for each call, and an instance whose memory has grown is thrown away. `rust/batch-fixture` has 48 KiB for ordinary calls, and grows only for large ones.

### Amounts

What others add to without looking is an amount, and **its name says so**: a table of amounts and an amount in it are other keys than a row with the same text. So `balances` / `gold` can be both, side by side,
and neither ever stands in the other's place. Whether something may be added there is known from the fact's own bytes, before anything is read.

- **How to write one.** `amount("balances", "gold")` gives the path, in TypeScript from `@chronolog/peer-session/canonical` and for a contract in Rust as in `rust/batch-fixture/src/words.rs`. `about` names the tables: `amounts: ["balances"]`.
  Writing to one that isn't named ends the call. In bytes, a table's step has a 5 before it and an amount's a 4 (docs/STATE_TREE.md §1). From the table on every step is marked, so a table can hold tables, and below a plain
  row there is never an amount.
- **What may stand there** is a whole number from 0 to 2^256 - 1. Whatever else `add` or `set` gives ends the call, and so does an `add` that comes to more in a topic that the fact writes; `at_most(amount, most - n)`
  asks first. In a topic that a fact only adds to, nobody can refuse it any more: the sum is exact there, however large, and the contract limits what it issues.
- **`set` and `drop` of an amount need a `get` of it in the same call,** and none of its own `add`s since. The `get` sees all that was added before the fact's place, and if more turns up the fact is run again. What is added after
  makes the amount anew, from nothing. So nobody drops more than they saw. `drop` of a table of amounts needs an empty one. `move` needs no look, since nothing gets lost by it.
- **Reading.** `list` gives the keys with their marks, and `has` and `size` take any path. `get` gives one amount, never a whole table of them or a whole topic.

## Programs below a program

*The rules are those of `specs/tla/WritePhases.tla`, `SideBySide.tla`, `ProgramTable.tla` and `ProgramNotice.tla`.*

A topic below a batch program can have a program and a state of its own. The program above decides what gets there and what comes out of it, and never writes in its state.
A ledger holds contracts this way, a contract its parts, and each can be held the same way by whoever stands above it.

```text
admit    ledger ─► book ─► contract with parts          from the top down, one layer after the other
run                          ├─ part    ├─ part         each on the state that `admit` left, none hears another
settle   ledger ◄─ book ◄─ contract with parts          up again, with all that was said below
```

**A program has up to three functions,** and says in `about` which (`functions`, only `run` where nothing is said). *The runner calls them, and no program calls another.* So a call can always be thrown away and made
again, for a node that is missing or for a fact that is run ahead.

| Function | It is told | It says |
|---|---|---|
| `admit` | the fact; what the one above gave it | no, or yes with what those below are given: one part for `all` of them, one for `each`; and a `note` for its own `settle` |
| `run` | the fact; what the one above gave it | its outcome, and `up`: what it has to say to the one above |
| `settle` | the fact, its `note`, and of each below: the topic, the program, the answer and its `up` | its outcome, and its own `up` |

- **What the fact shows of other logs ([SHOWN.md](SHOWN.md)) every program below hears too,** as it does the time, the id and the author. Its `payload` is the `input` of the ask, and its `seal` is empty.
- **Whom a fact asks, and all that comes of it, follows from its bytes.** `bound` names them: `asks: [{ topic, program, fuel, input, uses?, signers?, begins? }]`, in the order of the topics, each once. `input` is the part of the payload
  that is for that one. `uses` and `signers` are for all that happens below, in the same form as in `bound`, by the names that the one below has for its topics; without `uses` it writes its own topic. *So nobody needs the module of the one below,
  or the state, to know what a fact may touch and cost.* Whoever writes the entry asks that program for its `bound` and puts the answer in.
- **Once it runs, a program below is asked for its own `bound` of its `input`,** and held to what the ask said: a use, a signer or an ask beyond it is a no.
- **The programs asked are content that the entry declares,** as those that are asked for a verdict. So whoever gets the entry can get them, and a name that leads nowhere holds up no log (`program:none`).
- **Where a program keeps others it says in `about`:** `below: ["book", "deal/*"]`, where `*` is one name. It asks nobody elsewhere, and writes nothing there itself. So a look at the names shows whose state a topic is.
- **What `admit` wrote stays, always.** What the work and the settlements wrote counts together or not at all. (Where a fact asks nobody, there is no work of others to undo: then what the program wrote counts as it says, also with a no.) A no in `admit` ends the way down after its layer. So whoever makes others compute can be made to pay for it, whatever comes of it.
  An `admit` that fails or needs more than its fuel has written nothing and says no. In a topic that begins with this fact nothing stays either, since then it has not begun.
- **One no is enough,** whoever says it. The outcome has the code of whoever said it, and `at`, the topic. What fails or needs more than its own fuel has said no.
- **`settle` is always called once nobody said no,** also where nobody below was asked. It gets everything at once.
- **Each runs on the fuel that the ask gives it,** less what the runner takes for calling it and what its own asks may take. `fuel` in the ask has to cover at least what its `bound` says and that call (`boundBelow` gives the sum); with less it is a no before it runs. *A program can't know how much it will be told:* what `admit` above gives it, and what the fact shows of other logs. So whoever tells it more than a little gives it more. The bound of the fact counts the ask whole, whether it is used or not.
- **Nobody writes in the state of another.** A topic with a program of its own is written by that one alone. The one above may read it: it names the topic in its `uses`, as any other. In `admit` and `run` it sees what stood there before the one below did anything, in `settle` what that one left. One below reads and writes at its own name and below, and knows no other names. What else it has to know it is given.
- **Names are put before names.** What stands at `book/deal-7` calls itself the topic with the empty name. Its parts are `x`, `y`. So a program is the same wherever it stands.

**Which program a topic has stands in its own state,** under the empty text, a key that no word of a program takes and no list names: `{ program, config, notice, next? }`. So one witness shows the program with the state, and nowhere is there
a second table. No row means that nothing began there. Who wants to know what stands below a topic asks the runner of this device, which looks at the rows.

- *A topic begins* by an ask with `begins: { config, notice }`, and only where nothing stands: its row is written if the fact counts. Else the fact is refused (`program:begun`).
  With `unlessBegun: true` in `begins`, an ask goes on where the topic has begun already, as one without `begins` would: if it stands with the same program and config, hasn't ended, and has no shorter notice and no fewer laws than the ask says.
  Its row stays as it is. So what somebody signed before another began the same topic still counts. The program sees by its state whether it has to set itself up. Whoever concludes from an ask that a topic is fresh looks for that word. Without `begins` there has to be a row with this program (`program:other`). A program's genesis `start` may also return `begins: [{ topic, program, config, notice, laws?, tested?, genesis }]` in its `done` answer; the runner writes each child's row and runs its `start` recursively up to 4 layers, aborting the whole start if any child refuses. Its `laws` and `tested` count from the first ask on, as those of any topic.
- *A tested law is paid by the topic it is for:* what its module computes goes off the fuel of the ask, as the program's own work does. If that runs out the fact is refused with `WORK_LIMIT`; a module that traps takes all that was left, and is a no (`program:law_failed`).
- *Another program, another config, a shorter notice and the end* are for the one above to say, in `settle`: `changes: [{ topic, from, program?, config?, notice?, end? }]`. It names the topic in its `uses` as `write`, which gives it the row and nothing of the state.
  Each is announced first, as `next`. The runner takes none whose `from` is earlier than the fact's time and the notice in force (`program:early`). From `from` on it holds without anybody doing anything: whoever asks names the new program. What counts is the
  time of the fact that asks, never a clock. Another announcement takes the place of the one before and begins the time anew; `{ topic, stays: true }` takes it back; `{ topic, notice }` makes the notice longer at once.
- *However short the notice,* nothing announced holds sooner than ten minutes later (`LEAST_NOTICE_MS`). So whoever only asks a program (`row` in the uses of the bound) needn't wait for what others may still write at that topic: with members who agree topic by topic, an entry lasts after one exchange as if nothing stood above the topics that it writes.
- *The notice in force* is the smallest of those on the way down from below the topmost program. The end of a topic takes along all below it, and nobody can promise more than what stands above does.
- *A program that has ended* keeps its row, so its name is never given again, and nothing below it can be asked.
- *Another program goes on from the state as it is,* if its `about` says that it can (`adopts`, `same`) and it has all of its tables of amounts. The entry that announces it declares both modules. Else it is refused (`program:follows`). *Not in this step:* a conversion below a program.

**A step can be judged at each layer.** `judge` runs the same functions over evidence. Whoever holds a judge for `book` alone can judge what the book and those below made of its `input`, and needs to know nothing of what stands above:

- *The step* has `given`, what the book was given and the `fuel` of the ask for it, and `input` as its payload. All names are the book's own. A run with `traceAt: "book"` gives the evidence, the topics and `given`.
- *Its own topic is among them,* with the row in it: a program or config that didn't stand there at that time gives `none`. So does the step in which it began.
- *Not judged:* whether one above said no, so that nothing of it counts. The roots after the step say that.
- This is for a program that the topmost one asks. Of one further below the notice in force and the number of layers depend on those above it.

At most 16 asks in one program's bound, 4 layers, 1 MiB `given`, and 64 KiB for `note` and `up`. *Not in this step:* messages between topics side by side during the work (`now` along arrows), and `later`.

## In a log

A log runs one under the interpreter `batch`. All topics of the program are bound together:

```ts
await session.bindTopic({
  topic: ['bank/account/*', 'bank/asset/*'], interpreter: 'batch', module: 'cas:sha256-…',
  config: batchConfig(programsOwnBytes, undefined, 'bank'),   // the limits, BATCH_LIMITS if you name none, and below which name it stands
  initialState: await putGenesis(cas, genesisBytes),
})
const { topics } = await session.boundOf('bank/account/*', payload)
await session.authorCommand({ topic: topics[0].name, command: 'entry', input: payload })
await session.query('bank/account/*', { name: 'ledger/read/1', ask })        // also queryFinal and queryAtSnapshot
```

- **Programs that begin with it are named too**, with the last argument of `batchConfig` (`names`): the host reads neither the program's own bytes nor its genesis, and a device that starts with nothing, or a
  service that keeps content, goes by what the log says in the clear. Whatever begins later is declared by the entry that begins it.
- **It stands anywhere in the tree.** The program names topics from its command's bytes alone, here `account/7f…`. Its binding says below which name it stands (`below: 'bank'`, or nothing for the
  root). The log puts that name and a `/` before every name that the program gives, and takes them away from every name that it tells the program. So calls, rights and states have the topic's one name,
  `bank/account/7f…`, and the program knows nothing of `bank`. All names it is bound to have to be below it (`BATCH_GENESIS_REFUSED`), and it stays there: a new version with another `below` is refused.

| Call of `LogSession` | What it gives |
|---|---|
| `bindTopic`, `rebindTopic` | Tries it first on this device: `BATCH_GENESIS_REFUSED` if the program doesn't take what it is to begin with, `BATCH_PROGRAM_NOT_FOLLOWED` if it can't take the topics over. Then nothing is written |
| `refusedPrograms` | The bindings in the log whose program couldn't take over, why, and which program goes on instead |
| `openCandidate` with `after` | What a change would do before anybody carries it out: a copy of the domain that goes on as if these `bind`s and `rebind`s had just been carried out, such as those of a proposal that waits. `simulate` tries commands on it and `query` reads it. `CANDIDATE_BIND_REFUSED` if the program can't take over |
| `boundOf` | The topics a payload uses, its fuel, and `signers`: whose signatures it holds. `null`: it would be refused with `program:work_limit`. `BATCH_PROGRAM_FAULT`: the module broke the interface, and says how |
| `boundBelow` | What a program says of an `input` if it stands below the bound one: `fuel`, `uses` and `signers` for the ask |
| `query`, `queryFinal`, `queryAtSnapshot` | The program's answer in bytes. `BATCH_INTERFACE_UNKNOWN` if it doesn't offer that interface, with those that it offers. Naming a topic held by a sub-program routes to that sub-program directly (or pass `at` explicitly) |
| `held` | The program, config, effective minimum notice and `ended` state holding at a sub-program topic at `atMs`, walking ancestor prefixes |
| `batchTopics` | The names of the topics that have something in them |
| `changes` | What differs between two snapshots or two states that `finalState` gave, topic by topic. From `null` it is everything. If the topic has a program of its own below another, it is about that one. What stands below it is left out, or with `below: true` each program there tells its own, and `take` hears which one it is. `BATCH_CHANGES_OTHER_PROGRAM`: begin again from `null` |
| `finalState` | Where the final state lies, the root over all topics, the cut and the binding |
| `prove`, `proveBranch` | A witness for what a final state has at a path, or that it has nothing there. `proveBranch(prefix, path, at)` proves a branch root inside the domain root (`path: null`) or a row directly against that branch root |

- **The program says who may write.** Neither the log's `write` nor the domain's guest limits judge an entry whose commands are all for batch programs, so nobody
  can freeze through the page what somebody has in a ledger ([AUTHORITY_MODEL.md](AUTHORITY_MODEL.md) §2.9). Anybody's entry reaches it, from a key that
  the log has never seen too, and a program that doesn't look at the author lets everybody do everything. In a private domain nobody gets that far
  without `write` there. How a device keeps junk out: [Keys without a right](#keys-without-a-right) and [What members send](#what-members-send).
- **One write may hold a payment and what it is for:** a command of the program beside commands of other topics (`more` of `authorCommand`, `updates` of an app's `submit`). All count, or none
  ([PARALLEL_FOLDS.md](PARALLEL_FOLDS.md#batch-programs)). Then the author needs `write` for the others.
- **What runs it is loaded when a log has such a binding**, and never before. A log without one loads nothing of it.
- **A module that is no program, a config or a beginning that it doesn't take** don't stop the log: every device refuses its facts alike.
- **`limits.fuel` of the domain has to be at least what a fact can count** (`fuel` of `boundOf`). Otherwise it is refused with `FACT_FUEL_EXCEEDED`.
- **A part of the state that can't be read is no outcome.** The fold stops before that fact and shows what came before it (`interruptedFolds`). It goes on
  when the part is there.
- **A session merges what was only added** when a fold ends.
- **A final state can be written down** (`state` of `finalState`) and used later, as long as its parts are there. The device keeps those of the last ones only.
- **`prove` reaches down to the rows of every program,** since the runner keeps the trees of all.
- **Opening reads the top of the state.** A payment then reads the parts on its way: with 3,000 rows, 4 parts and 7.

## Keys without a right

Anybody makes keys without end, so a good signature is no reason to keep what one of them sent. **Whoever judges such an entry is a voter or another
device that runs the program, never the service.** The service holds and passes on. It runs no program, and nothing rests on its word.

- **A device tries the entry first,** behind all that it holds and that isn't ordered yet, one after the other, as it shows its own writes. If the
  program accepts it, or takes something for it, the device keeps it and passes it on. Of any other nothing stays, and nobody hears of it from there. Of
  two payments with the same money the first one comes in.
- **What comes to nothing counts against who sent it:** the link, or the caller of a service. Counted is the fuel that `bound` announces, not the number
  of entries. One sender may have 16 of the costliest entries of the domain (`limits.fuel`) tried in vain in a minute, all together 64 (`TRIED`). What is
  covered costs nothing.
- **An entry that a certificate or a counting vote names is taken always,** whatever comes of it here. One that a member only proposes in a batch is taken on that
  member's account: it may cost as much as one sender's, and no other member's proposals suffer from it.
- **The service hands such an entry on** to the voters and orderers that are connected, stores nothing, and answers `VOTERS_JUDGE` with their number. With `voters: 0`
  nobody there can check it now. It hands on up to `HANDED_ON` for each caller (`caller` of `createLogServiceHandler`) and in all, and a voter can ask it to hand on
  nothing more from one caller for a while. Once a batch or a vote names the entry the service takes it, from whoever brings it: it says which ones it
  still lacks (`wants`, in the answer to a vote, about certificates and to a pull), and a device that has one gives it. Where the log has the service itself vote on the domain, the service stores it at once, because that is what it votes for.
- **The payer's device keeps the entry** until it is in. It goes to the service again when a voter comes, when a batch names it, when something it reads changed here, or
  after batches that came without it, twice as many each time. Never by the clock.
- **A service that lies stops nothing.** It may say that nobody is there, or say that it handed the entry on and drop it. Over any link to a voter the entry still
  comes in, and no refusal is ever taken from the service's word: why a payment isn't covered, the payer's own device says.

## What members send

Whoever may write in the domain has their entries kept at once and without a trial, by the service too. So a payment gets through while nobody is there who can
judge it. **That holds as long as no more than 256 of their entries of one day came to nothing** (`SPARED`; all devices of a person together, by the dates
that the entries have). Past that theirs go the way of a key without a right: tried first, and kept if something comes of them. So a member can't fill a log with entries that a
program refuses for nothing, and nobody is shut out: what is covered always gets in.

- **The service, which runs no program, counts those that no batch and no vote named yet.** It hands the next ones on to the voters and answers `VOTERS_JUDGE`. Of a
  private domain it can't tell which entries are for a program, so there only the log's `ingressRateLimit` holds a member back at the service, and the devices keep theirs out.
- **What a certificate or a counting vote names is taken always,** here too.

## Topics

Each topic has a state tree of its own. Which topics a fact uses follows from its bytes alone, before anything is read: `bound` names them, sorted, at
most 512, with what is done to each.

| How | It means | Two facts that use it |
|---|---|---|
| `read` | The outcome may depend on what is there | do not get in each other's way if both only read |
| `fixed` | It reads something that never changes once it is there, such as a program under its hash | as with `read` |
| `write` | What is there afterwards is new | have to run in the order of the log |
| `spend` | As `write`, and nothing that is added there before it can make it fail, as with a payment out of a balance | as with `write` |
| `add` | Something there grows, and no outcome depends on it | do not get in each other's way if both only add |

- **Say `fixed` and `spend` only where they are true.** Where members agree topic by topic, an entry counts within one exchange. With `read` and `write` its effect
  is sure only once that time is closed there, since something dated earlier may still come. With `fixed` and `spend` it is sure at once, and an app says so.
  A fact that writes no topic has no place there, and doesn't count.
- **Turns.** A use can name a turn after its how (`['row/7', 'write', 1]`; without one it is the first, 0). They matter only where members agree topic by topic
  (docs/FINALITY.md, "Histories by topic"): a fact comes next in a topic only once it stands in those it writes in earlier turns. Put what belongs to its signers
  first and what others use too after that. Then a fact that can't go through keeps nobody else waiting.
- **Facts that share no topic can run together or apart**, on one device or several. The states come out the same.
- **What is only added** need not have its state at hand: the caller gives the topic as `unseen`, gets what was added in `adds`, and `merge` puts them in later,
  in any order. The state is the one that `run` gives. That can't fail: where an [amount](#amounts) belongs nothing else ever stands.
- **A topic with nothing in it is as one that never was.** Its state is `null`, before its first row and after its last one went.
- **A program sees only the topics that `bound` named,** and may do there only what it said. A word about any other fails, and the outcome is `program:work_limit`. If the caller
  gave too few, that is a fault of the caller (`topics`), and no outcome.
- **Every node belongs to one topic.** A node that was read for one topic is never used for another, though the digest be the same. A bad copy of one
  topic then stays there. In a private log every topic has keys of its own.
- **A value can name a content by its hash,** `cas:sha256-…` as a text, such as a file or another program. The runner lists these beside the new node (`content`: sorted, each once, at
  most 256) and links them in it, so whoever keeps the state keeps them too. When it reads a node it checks the list against the values: one too many, one too few or
  another one, and it is a wrong node. So nobody can hang content on a state by serving a copy. The runner does not look whether a content is there. Whoever keeps the new nodes does.
- **Every part says where in its tree it lies**: `level` counts from the lowest nodes of its map or list up, `near` is the first 16 bits of its place there. A store can thus
  keep together what is read together, and a link says where to look for the part below. Neither is in a digest. One that is wrong leads nowhere,
  as if the part were missing, so a wrong one costs a fetch and never changes an outcome.
- **The root over all topics is the caller's.** The program never sees the list of them.

## In a private domain

A session does all of this by itself, and a program knows nothing of it: its paths are the same. The runner writes trees whose places stand under the keys that
`BatchTopic.keys` and `BatchContext.stateKey` say.

- **Each topic has two keys for each epoch of the group,** those of its place in the domain's tree (`['tree', topic]`, docs/STATE_TREE.md, §8.6). The number of a key
  is the epoch's. The runner gets those of all epochs until now and writes with the last one.
- **A fact writes with the key of its place in the log**, so every device gets the same roots. Where an epoch ends, a call ends too. What was only added is put in with the
  key of when it was added: its epoch stands before it (4 bytes, the lower one first). A program that takes over writes with the key of its own place.
- **After a new epoch a topic stays as it is**, and only what changes stands under the new key. The rest of the domain's state is written anew.
- **Before the group has its first key**, a domain with a program has no state. The program begins under that key.
- **The nodes lie sealed at the service**, each with the group's key of when it was made, and it names the epoch. The service sees how many there are, how large they are, which
  one leads to which, their `level` and `near`, and when they are read. It sees no row, no key of one, and not which content a row names.
- **Name a fact's content by its own hash** (`content` of `authorCommand`). The fact then declares a sealed copy, and so shows nobody which module or file it is. The
  program learns the content's own hash, once all of the copy was opened and is what it says. Anything else that is declared stands for itself. Content that
  the service has in the clear already stays there. For other programs it is the same, except that whatever this device has as public only is declared as it is.
- **Whoever reads a row can fetch what it names** (`fetchContent`). Before that a device doesn't know where it lies.
- **A device that lacks a key has no outcome** for what needs it. The fold stops there (`key-missing`) and goes on when the key is there.
- **A witness for something that isn't there shows places of other rows**, and so does one for a row that comes or goes. From a place anyone can try out what the key is. So
  `prove` refuses it (`STATE_TREE_NEIGHBOUR`) unless the caller says `neighbours: true`.

## A fact that is its own entry

A payload may bear its author's own signature. Then `bound` also says whose it is, its id, its dates and which signature is to be checked. What proves the
payload and is not in its id stands beside it as `seal`. With a wrong seal there is no `entry`, and `run` refuses the fact.

## Signatures

The module checks none itself. It asks with `signed` (`by` is the id of the key), and the host finds the key.

- **`bound` names in `signers` whose signatures the program will ask about,** sorted, at most 512. The author need not be among them. So whoever
  gets a fact knows from its bytes alone which keys it takes. In a log the entry has to name them too (`signers`, [ENTRY_FORMAT.md](ENTRY_FORMAT.md) §4),
  or it is refused with `ENTRY_NEEDS_KEY:<topic>`. The session does that when it writes. If it can't get a key, it throws `ENTRY_KEY_UNKNOWN:<id>` and
  writes nothing: `passKeys` gives it one that came with what is to be signed.
- **A signature of anybody else doesn't hold,** whether the key is on this device or not. Otherwise the outcome would depend on what a device happens to have.
- **A key that `bound` named and that isn't here** (`BatchHost.key`) is a fault of the host, and no outcome.

## Units that are free

A program often does something for nothing up to a limit: so many payments a month for each account, before a fee is due. `spend(row, at, units, allowance)`
of `chronolog-tree` ([`allowance.rs`](../rust/core/tree/src/allowance.rs)) counts them, the same function that counts [guests](FINALITY.md#guest-limits).
The row has 16 bytes, the number of the last window and what was used in it, and the program keeps it in the account's own topic. Windows begin at multiples of
`window_ms`, so two ways of using the same allowance name the same window. The answer says how many of the units were free; the program charges for the others
in the same run, or refuses. With 0 units it only says what is left and when there is more, for a page that asks.

- **The time is the one that counts in the domain** (`atMs`), never the date that an author gave.
- **Whose units are used is for the program to check.** An entry can name any account as the one that pays. Take units only from an account whose key signed:
  the author's, or that of one of the `signers`. For any other name use the author's own. Without this check strangers use up somebody's units.
- **A refused entry that made work counts for it** and stays charged, like a fee. Units don't come back.

## Asking another module

While it judges a fact, a program can ask another module. There are two kinds.

**A program that it brings along** (`ask`), such as a contract it keeps in its state: it gives its bytes, a message and how many `instructions` it may take. It is called like a batch
program (`memory`, `alloc`, `call`), metered in the same way, and gets an instance of its own for each question. The words tell it nothing: whoever says one there has no answer. So it answers from the
message alone. The host reads neither the message nor the answer, but hands them on. There is no answer (-1) if the bytes are no such
program, if it traps, takes more than it may or than 16 MiB, or says more than 128 KiB. All that is the same on every device, so the asking program may refuse the
fact for it. What a program lets others take counts whether they take it or not, and so do 400 instructions for each byte of the program and 250,000 for its instance.

**A batch program that made a step elsewhere:** what does it say of that step (`verdict`, with a `judge` message)? It costs `judgeFuel`. **A fact may ask only the modules that it declares** (`content` of the fact, which its id has to cover). A log orders a fact once what it declares is there, so the module can be had. For any
other there is no verdict, and nobody looks for it. Otherwise one fact that names a module nobody has would stop the log for good. There is no verdict either
if the content is no program.

**What the other log decided follows from the step alone,** and the asking fact only has to bring what is needed to see it:

- *Signatures:* one by somebody whom the step's own `bound` doesn't name was none there, and is none here. For all others the `bound` of the asking fact has to name the signer too. If it doesn't, there is no verdict, and never the verdict that the signature is wrong.
- *Programs below:* `content` in the `judge` message says what the step's entry declared, and whoever asks has to check that against the signed entry. A program that isn't in it was refused there (`program:none`), and so it is here.
  The asking fact has to declare the others too, or there is no verdict. A message without `content` says nothing about it, and there is none either.
- *Other content:* the same holds for the modules of tested laws and for the proofs that `zk_verify` checks.
- *What the entry declared (`declared`):* the `content` of the message says it, 1 or 0. The asking fact need not declare the same, since nobody looks at the content itself. So a 1 says that the other log had it, and not that this one does. Without `content` there is no verdict.
- *Shown laws:* what was shown in the other log when it took the step nobody here knows, so there is no verdict of a step that asks for it (`law_shown`, `laws`, or a tested law with an id).
- *Work:* `judgeFuel` is for all the programs of the step together.

The suites of a program that asks play the log themselves: `other.verdict(message, host)` is what a log would have the asking one hear, with every signer taken for named.

## Following another program

`follows` says whether a program can go on from the one before it: with the states as they are (`same`), after converting them (`converts`), or not at all.
It also tries the new config, which would otherwise stop the log at the first fact.

`adopt` converts one topic. A large one takes several steps: each gives the state so far, the place to go on from and how many steps are left, and the
caller calls again with that.

- **No topic is too large.** A step takes a fixed number of rows, so its work does not grow with the topic. Otherwise somebody could fill their own
  account until no new version can take it over. The number of steps left falls with each one and is at most 2^20.
- **It can be done in advance.** The result depends on the topic, its name and the two configs, and on nothing else. As long as the topic's root is the
  same, so is the result. Whoever finds the result missing makes it then.
- **No amount is lost.** A conversion can only `move` amounts: leave them, rename them, add up several into one. `set`, `add` and `drop` of an amount fail there. Every table of amounts that the old program names has to be among the
  `amounts` of the new one or in the `moves` beside the module that it follows; otherwise it is refused with `amounts` before any topic is touched. After the last step of a topic the tables in `moves` have to be empty there, or it
  is `program:failed`. A program that no longer wants a table still names it in `amounts`, and empties it by ordinary entries.
- **All or none.** If the program refuses one topic, the program before it goes on for all.
- **A log tries each change once**, at its place in the order, one after the other. A program that comes third follows the second, also on a device that hears
  of both at once: so the binding lists what was bound before (`earlier`). A refused program isn't tried again. If the topics would let it later, bind it again.
- **A program that never began** leaves nothing to go on from: it can't run, or didn't take what it was to begin with. The next one begins afresh.
- **Between a batch program and a module of JavaScript** no topic can go over: one keeps trees and the other values.
- **`program:failed`** means that the module itself failed: it trapped, did not end, broke the interface or does not take the config. All devices see that
  alike, so it is a refusal. What this device lacks, or fails at, is thrown and tried again.

## Commands that need approval

A module that writes `approves: true` in `about` gets only commands that their author was shown and agreed to (docs/ENTRY_FORMAT.md §1, `approved`). The log's
fold refuses the others with `ENTRY_NEEDS_APPROVAL:<topic>` before a run, and they pay no fee. A caller that runs the module by itself has to do the
same. A step's proof has to show the part: that it names the command, and leads to the entry's root as the command does. The field is
left out where it isn't `true`.

## What is an outcome and what is not

Only what every device decides alike may be recorded. So a call either gives outcomes or throws, and what it throws is never recorded:

| Thrown | What happened | What to do |
|---|---|---|
| `MissingPartsError` | Nodes are not on this device. It names them with topic, `level` and `near` | Fetch them and call again |
| `BatchInterruptedError` | The same, after some facts were finished | Keep `done`, fetch, go on after it |
| `WrongNodeError` | Somebody's copy of the state holds a wrong node | Take another copy of it and of the one above it (`parent`) |
| `HostFaultError` | This device failed: no memory, no stack, a storage error | Try again later. WebKit may end the page instead, see below |
| `BatchFaultError` | The config or a key is not the program's, a topic was not given, or the facts are in the wrong order | Correct the call |
| `BatchProgramError` | The module failed at something that is no fact: a query, a list of changes, a trace, a log's beginning | Go on without it |

**WebKit can end the page's process when memory runs short.** If the system refuses it memory while that of a module grows, WebKit stops the process itself
(`mprotect failed`), and no code in the page can catch that. Chromium and Firefox give an error, which becomes a `HostFaultError`. In all three a new
instance that finds no room is one too. So what a page keeps has to be right at every moment, as after a power cut, and `memoryBytes` has to be small
enough for the smallest device of a log. It is the same on all of them, since a fact may be refused by it.

**A program can say that a refusal is for good** (`lasts: true` beside the code): with the same config it refuses that entry in every later state and at any
later time, as with a wrong signature or something that was done already. Where it doesn't say so, the entry may still go through later. Members who vote on
an entry needn't wait for one that is refused for good. The program answers for it: Chronolog takes its word.

## A program that fails

**No entry and no mistake of a program stops a log.** Each fact is a call of its own. If the module runs out of fuel or memory there, traps, says a word that it may not
or answers with something that is no answer, the fact's outcome is `program:work_limit`. It has taken all the fuel that `bound` said, nothing it wrote counts, and all others have the outcomes
they would have had without it.

- **It is the same everywhere:** the fuel, the depth of calls and the size of the memory are counted in the module itself, the words have fixed prices, and nothing is left from the call before.
  So `judge` finds from the evidence what `run` found, a failure too.
- **What was added to a topic can't be refused any more,** since the fact counted when its topic was perhaps not even there. So putting it in is the runner's, and it never fails.
- **What it costs:** a fact that makes the module run without end takes at most the fuel that it named, or `maxGuard`, on every device.
- **A step that needed a verdict itself** gets one from its own log's `judge`, and none from another program: that would go on without end. So nobody can be
  convicted there of a wrong outcome of such a step. A step that asked a program it brings along is judged everywhere.

## Work

All work is counted in instructions of the metered module. The runner's own work has prices in the same unit and is paid before it is done.

- **A fact** may take what `bound` says from its bytes, in units of 10,000 instructions (`fuel`), and at most `maxGuard`. That covers its message, the program's instructions, the words, and what it lets others take.
  Its outcome says how much it took (`fuel`). With exactly enough it goes through, and with one instruction less it is refused, on a warm device as on a cold one.
- **Asking whether something is declared** (`declared`) costs a word and its 32 bytes, 5,512 instructions, whatever the answer. Nothing is loaded for it, and it needs no evidence: the list is part of the fact.
- **Checking a proof** (`zk_verify`) costs 64 instructions for each byte of the declared content, and then what the metered verifier runs: usually some 500,000 units of fuel, and up to some 10 million more for a large
  program. It gets what the fact has left, and never more than 40 million units: a proof that takes more holds nowhere, and what it took is paid. `bound` has to have room for it.
- **A fact may use as much memory as `memoryBytes` allows,** each anew.
- **What a log begins with** has to fit into one message and the module's memory. More comes in by entries.

### What it costs

`node bench/batch-program.ts --rounds 3 [--browsers --throttle 6]` measures it with the test program: a payment reads and writes two rows. Other jobs on the machine show in it, so compare
rows of one run only.

## For the ledger

`~/chronolog-ledger/crates` is written for the interface before this one, in which the program kept the nodes itself. For it this changes:

| Before | Now |
|---|---|
| `tree.rs`: a store of nodes, loading and making them, their digests | Goes. `get`, `has`, `size`, `list`, `set`, `drop`, `add`, `offer`, `move`, and `soon` for the rows whose keys the entry's bytes name |
| The loop over a batch: `needs`, nodes that come, `done` with the new ones | Goes. One call is one fact: `run` with it, `judged` as the answer. It ends early by itself where something is missing |
| `Tables::get`, `size_of` | `get` and `size` with the path `[table, key]`. `size` gives a row's bytes without reading them into memory |
| `Writes { emptied, rows, adds }` | The core still answers with them. After it `drop([table])` for each table of rows that is emptied (of one with amounts, `list`, and `get` and `drop` for each), then `set` or `drop` for the rows, then `add` or `offer` for the adds |
| `Add::Money(asset, u128)` | `add` at `amount(table, asset)`, with a whole number instead of 16 bytes. The runner sums them, exactly, also past 128 bits. The tables of balances go into `amounts` of `about`; what the core reads and writes there is a `get` and then a `set` of the amount ([Amounts](#amounts)) |
| `Add::Row` | `offer`, for a row that only one entry can make. If two make it, the greater bytes stay, so its key has to come from the entry's id |
| `size.rs`, `room` and `guard` in `bound` | Go. `fuel` alone counts, one unit for 10,000 instructions, words and message included, where the ledger's `GUARD` is 2,000 |
| `waiting`: an add that failed | Gone. What is added to a topic that the fact doesn't write never fails and is never lost |
| Memory that lasts for a batch | Gone. Nothing lasts from one fact to the next, so what is worked out once for a batch (a decoded config) is worked out for each fact |
| `asks` with a number of its fact, `modules`; `verdict` as a message | `ask` with the program's bytes, and `verdict`, which answers at once |

- **The core stays as it is:** `state.rs` and what judges ask for rows through `Tables` and answer with `Writes`. No word stands in between, so what Lean says about it stays true.
- **Every row's root changes,** since a table's rows are CBOR values in the runner's tree. A ledger begins anew.
- **The fuel of each kind of entry has to be measured again,** by calling with the state cold, and set in `bound` with room for the longest path. A program says too little if honest entries come to `program:work_limit`.

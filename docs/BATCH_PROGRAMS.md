# Batch programs

A batch program is a WebAssembly module that keeps its state in trees, one for each topic. It gets the roots of some topics and a batch of facts. It
gives their new roots, one outcome for each fact and the nodes that are new. It is for programs whose rules are too much work for a reducer that runs
once for each fact, such as a ledger.

The code is in `packages/materializer/src`, unless a path says otherwise:

| File | What it holds |
|---|---|
| `batch-types.ts` | What callers see: `BatchProgram`, the errors, what is recorded |
| `batch-program.ts` | The host: `loadBatchProgram`, the loop, the limits |
| `batch-messages.ts` | The messages between host and module, in canonical CBOR |
| `state-node.ts` | How a node of a state lies in the content store. Described only there, and used for the trees of domains and pages too |
| `batch-nodes.ts` | The nodes a run reads and makes, and that each of them is the right one |
| `batch-machine.ts` | One instance of a module, called under the meter |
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
- **A refused fact may change a state.** A ledger takes its fee. Only `program:work_limit` never changes anything.
- **Sign and compare only a state's `root`.** `top` says where this device finds the state. Two devices may have cut the same state into other nodes.
- **`atMs` is the time that counts.** Where a log orders in batches, that is the time of the batch for all its facts, never the date their author gave
  them. Otherwise an old date would revive what has run out. `sinceMs` is the `atMs` of the fact before the first one, whatever came of it. Time never
  goes back: if it does, the call throws `BatchFaultError` with `time`. That is all `sinceMs` is for. No outcome may depend on it: whoever judges a single
  step does not have it.
- **How facts are cut into batches changes nothing**: not a root, not an outcome. Nor does it matter whether an instance is warm or fresh.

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

- **It stands anywhere in the tree.** The program names topics from its command's bytes alone, here `account/7f…`. Its binding says below which name it stands (`below: 'bank'`, or nothing for the
  root). The log puts that name and a `/` before every name that the program gives, and takes them away from every name that it tells the program. So calls, rights and states have the topic's one name,
  `bank/account/7f…`, and the program knows nothing of `bank`. All names it is bound to have to be below it (`BATCH_GENESIS_REFUSED`), and it stays there: a new version with another `below` is refused.

| Call of `LogSession` | What it gives |
|---|---|
| `bindTopic`, `rebindTopic` | Tries it first on this device: `BATCH_GENESIS_REFUSED` if the program doesn't take what it is to begin with, `BATCH_PROGRAM_NOT_FOLLOWED` if it can't take the topics over. Then nothing is written |
| `refusedPrograms` | The bindings in the log whose program couldn't take over, why, and which program goes on instead |
| `openCandidate` with `after` | What a change would do before anybody carries it out: a copy of the domain that goes on as if these `bind`s and `rebind`s had just been carried out, such as those of a proposal that waits. `simulate` tries commands on it and `query` reads it. `CANDIDATE_BIND_REFUSED` if the program can't take over |
| `boundOf` | The topics a payload uses, its fuel, and `signers`: whose signatures it holds. `null`: it would be refused with `program:work_limit`. `BATCH_PROGRAM_FAULT`: the module broke the interface, and says how |
| `query`, `queryFinal`, `queryAtSnapshot` | The program's answer in bytes. `BATCH_INTERFACE_UNKNOWN` if it doesn't offer that interface, with those that it offers |
| `batchTopics` | The names of the topics that have something in them |
| `changes` | What differs between two snapshots or two states that `finalState` gave, topic by topic. From `null` it is everything. `BATCH_CHANGES_OTHER_PROGRAM`: begin again from `null` |
| `finalState` | Where the final state lies, the root over all topics, the cut and the binding |
| `prove` | A witness for what a final state has at a path, or that it has nothing there. The path begins with the topic. It leads to the root over all topics |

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
- **A session merges what was only added** when a fold ends. What a `merge` can't put in yet waits in the topic and is stored with it.
- **A final state can be written down** (`state` of `finalState`) and used later, as long as its parts are there. The device keeps those of the last ones only.
- **`prove` reads trees of our kind** (`rust/core/tree`). A program that keeps another kind gets `BATCH_PROOF_FORMAT` below its topics.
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
- **What is only added** need not have its state at hand: the caller gives the topic as `unseen`, gets the amounts in `adds`, and `merge` puts them in later,
  in any order. The state is the one that `run` gives.
- **A topic with nothing in it is as one that never was.** Its state is `null`, before its first row and after its last one went.
- **The module only sees the topics it was given.** A fact whose rows lead into a topic that `bound` did not name is refused by the module. If the host
  gave too few, that is a fault of the host (`topics`), and no outcome.
- **Every node belongs to one topic.** The module never takes a node it read for one topic into another, though the digest be the same. A bad copy of one
  topic then stays there. In a private log every topic has keys of its own.
- **A row can name a content by its hash**, such as a file or another program. The module lists these beside the new node (`content`: sorted, each once, at
  most 256), and the host links them in it, so whoever keeps the state keeps them too. With a node that it asks for, the module gets that list back and
  checks it against the rows: one too many, one too few or another one, and it is a wrong node. So nobody can hang content on a state by serving a copy. The
  host does not look whether a content is there. Whoever keeps the new nodes does.
- **Every part says where in its tree it lies**: `level` counts from the lowest nodes of its map or list up, `near` is the first 16 bits of its place there. A store can thus
  keep together what is read together, and a link says where to look for the part below. Neither is in a digest. One that is wrong leads nowhere,
  as if the part were missing, so a wrong one costs a fetch and never changes an outcome.
- **The root over all topics is the caller's.** The module never sees the list of them.

## In a private domain

A session does all of this by itself. A program has to bring what `BatchTopic.keys` and `BatchContext.stateKey` say: trees whose places stand under keys.

- **Each topic has two keys for each epoch of the group,** those of its place in the domain's tree (`['tree', topic]`, docs/STATE_TREE.md, §8.6). The number of a key
  is the epoch's. The program gets those of all epochs until now and writes with the last one.
- **A fact writes with the key of its place in the log**, so every device gets the same roots. Where an epoch ends, a call ends too. What was only added is put in with the
  key of when it was added: its epoch stands before it (4 bytes, the lower one first), also in `waiting`. A program that takes over writes with the key of its own place.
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

The module checks none itself. It asks the host about some of them (`needs`: `by`, the id of the key, `message`, `signature`), and the host finds the key.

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

While it judges a fact, a program can ask another module (`asks` in `needs`, each with the number of the fact it is for). There are two kinds.

**A program that it brings along,** such as a contract it keeps in its state. The ask names it by content hash and says how many `instructions` it may take. Its bytes
come in `modules`, once in a call: the host keeps them until that ends. It is called like a batch program (`memory`, `alloc`, `call`), metered in the same way, imports nothing, and gets an instance of its own for each
question. So it answers from the message alone. The host reads neither the message nor the answer, but hands them on. There is no answer (null) if the bytes are no such
program, if it traps, takes more than it may or than 16 MiB, or says more than 128 KiB. All that is the same on every device, so the asking program may refuse the
fact for it. What a program lets others take counts whether they take it or not: at most as much for a fact as that may take itself. A program that asks for one without giving it
fails at that fact. It has to see to it that a fact never relies on bytes that only another fact brought.

**A batch program that made a step elsewhere:** what does it say of that step (a `judge` message, without `instructions`)? **A fact may ask only the modules that it declares** (`content` of the fact, which its id has to cover). A log orders a fact once what it declares is there, so the module can be had. For any
other there is no verdict, and nobody looks for it. Otherwise one fact that names a module nobody has would stop the log for good. There is no verdict either
if the content is no program.

The other step's signatures count as the asking fact's: its `bound` has to name their signers. If the other module asks about one that it didn't name, there
is no verdict, and never the verdict that the signature is wrong.

## Following another program

`follows` says whether a program can go on from the one before it: with the states as they are (`same`), after converting them (`converts`), or not at all.
It also tries the new config, which would otherwise stop the log at the first fact.

`adopt` converts one topic. A large one takes several steps: each gives the state so far, the place to go on from and how many steps are left, and the
caller calls again with that.

- **No topic is too large.** A step takes a fixed number of rows, so its work does not grow with the topic. Otherwise somebody could fill their own
  account until no new version can take it over. The number of steps left falls with each one and is at most 2^20.
- **It can be done in advance.** The result depends on the topic, its name and the two configs, and on nothing else. As long as the topic's root is the
  same, so is the result. Whoever finds the result missing makes it then.
- **All or none.** If the program refuses one topic, the program before it goes on for all.
- **A log tries each change once**, at its place in the order, one after the other. A program that comes third follows the second, also on a device that hears
  of both at once: so the binding lists what was bound before (`earlier`). A refused program isn't tried again. If the topics would let it later, bind it again.
- **What a program couldn't put in** (`waiting`) is given to the next one's `merge`, as the last one wrote it, after the conversion.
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
| `BatchFaultError` | The config, a state or a key is not the program's, a topic was not given, or the facts are in the wrong order | Correct the call |
| `BatchProgramError` | The module failed at something that is no fact: a query, a list of changes, a trace, a log's beginning | Go on without it |

**WebKit can end the page's process when memory runs short.** If the system refuses it memory while that of a module grows, WebKit stops the process itself
(`mprotect failed`), and no code in the page can catch that. Chromium and Firefox give an error, which becomes a `HostFaultError`. In all three a new
instance that finds no room is one too. So what a page keeps has to be right at every moment, as after a power cut, and `memoryBytes` has to be small
enough for the smallest device of a log. It is the same on all of them, since a fact may be refused by it.

**A program can say that a refusal is for good** (`lasts: true` beside the code): with the same config it refuses that entry in every later state and at any
later time, as with a wrong signature or something that was done already. Where it doesn't say so, the entry may still go through later. Members who vote on
an entry needn't wait for one that is refused for good. The program answers for it: Chronolog takes its word.

## A program that fails

**No entry and no mistake of a program stops a log.** Whatever a module does wrong with a batch (it runs out of work or memory, traps, gives an answer that is
none, counts more than it said), the batch is made smaller until one fact is left. That one is decided alone: in a fresh instance, with twice as much of
everything. If it fails there too, its outcome is `program:work_limit`, and all others have the outcomes they would have had without it.

- **What a fact comes to is what is decided alone.** It is the same everywhere: every device asks for nothing beyond the outcome, does not look at a topic that
  is only added to, and has the same nodes, since a program cuts a state in one way and calls any other cut a wrong node.
- **A batch is a shortcut to that.** With every program whose `bound` is true it comes to the same. With another one, an instance that has the nodes already can pass
  where a fresh one fails, so two devices may come to different roots. Whoever sees that their root is not the one that was signed runs the facts once more with
  `alone: true`, which decides each by itself, and then all agree. It is slow, and only for that.
- **What was added to a topic can't be refused any more,** since the fact counted when its topic was perhaps not even there. If the program fails to put
  it in, the topic stays as it was, and what was added is in `waiting`. The caller keeps it beside the topic, shows it as arrived and waiting, never as missing, and gives
  it to `merge` again under the next program.
- **What it costs:** a fact that makes the module run without end takes four times what a batch may take, about 1.7 × 10^10 instructions, on every device.
- **Not settled by `judge`:** it runs a step from its evidence and loads no nodes. If the module fails at a fact only while it loads or writes, a judge finds another outcome than
  `run`. So a vault needs a program whose `bound` is true.
- **A step that needed a verdict itself** gets one from its own log's `judge`, and none from another program: that would go on without end. So nobody can be
  convicted there of a wrong outcome of such a step. A step that asked a program it brings along is judged everywhere.

## Work

All work is counted in instructions of the metered module. The host's own work has prices in the same unit and is paid before it is done.

- **Judging a fact** has a guard: the program's `guard` times what `bound` says of the fact, at most `maxGuard`. The meter starts anew for each fact.
- **Programs that a fact asks** may together take as many instructions again. Taking one in costs 400 for each of its bytes, once in a call, and an instance 250,000; that counts as loading.
- **Loading and changing** may take 2^32 instructions and 4 verdicts of other modules for a batch, however large it is.
- **A fact that could need too much memory is refused from its bytes alone.** `bound` says how much memory it can need at most, with all its nodes
  (`room`). If that is more than `memoryBytes`, the outcome is `program:work_limit`, on every device, before anything is read.
- **What a log begins with** has to fit into one message and the module's memory. More comes in by entries. With the test module and 128 MiB, 100,000 accounts with a
  topic each fit, and 150,000 don't.

### What it costs

`node bench/batch-program.mjs --rounds 3 --browsers --throttle 6`, with the test module: a payment reads and writes two rows. In µs for each payment, state
100,000 rows, the best of three rounds. Other jobs ran on the machine (x64), so compare the columns with care.

| | Node | Chromium | the same, 6 times slower | Firefox | WebKit |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10,000 at once, all rows in one topic | 717 | 768 | 6,600 | 1,800 | 2,780 |
| by 1,000 | 860 | 750 | 6,270 | 3,860 | 3,490 |
| one by one | 1,620 | 3,210 | 15,500 | 8,350 | 5,490 |
| by 16, each time a fresh instance | 1,200 | 1,770 | 12,500 | 6,740 | 20,900 |
| taking over from another program, for each row | 50 | 62 | 409 | 269 | 160 |
| a plain instruction, in ns | 0.06 | 0.20 | 0.22 | 0.13 | 0.54 |
| an instruction that waits for memory, in ns | 6.9 | 6.2 | 40.5 | 8.7 | 11.3 |

- **With a topic for each account it is much less:** in Node 177 at once, 162 by 1,000 and 646 one by one, with 100,000 rows in 63,097 topics.
- **The module's memory** stays at 10 to 34 MiB, 79 with the state after each payment. Node's process took 2,055 MiB at most, which includes the test's own store.
- **The largest fact:** with 128 MiB, one that changes 8,000 rows of one topic takes 4.3 × 10^9 instructions in a fresh instance and 3.1 in a warm one, 1.3 and
  0.7 s in Node. With 32 MiB it is 1,900 rows and 0.7 × 10^9.
- **A fresh instance is dear in WebKit,** about 0.3 s each. So a host keeps its instance, and a change of the program is felt there.



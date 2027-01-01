# Parallel folds

A domain fold runs independent facts at the same time. Every replica still ends with the state, outcomes, fuel and receipts of folding the facts one by one in log order, whatever the schedule. This page describes how that is kept, and how OS shell commands use it.

## Scheduler (`DomainFoldEngine.fold`)

`fold(rows)` takes facts in any number and from any number of calls, and keeps the unfinished ones in log order. Programs declare nothing about what they touch: the engine notes each key a run reads, with what it read there (a topic's state and program, a topic's or an author's last write, or a whole table where a program lists one), and the keys it writes. Topic states are compared as the objects they are, so noting and comparing never goes through one.

- **Start.** A fact runs as soon as nothing before it that is unfinished is expected to change the topics it writes or expects something of. Up to 32 facts run at once, among the oldest 128. It runs on a view of its own: the committed state plus every finished fact before it that stands.
- **Commit.** Facts commit strictly in log order. A run stands only if every key still reads as it did; otherwise it runs again. Where a run made anew comes to the same state of a topic, the engine keeps the earlier object, so what read that still stands. So state, outcomes, fuel and receipts are those of folding one by one.
- **Barriers.** An upgrade or an import runs alone, and nothing after it starts before it commits. A program that is not `parallel` waits until it is the oldest.
- **Late facts.** A fact that sorts before unfinished ones takes its place among them, and those that read what it changed run again.

`ahead` is the engine with every finished fact that rests on nothing unfinished. Sessions show it and write from it, so a long command holds up only what depends on it. It never holds a state that some set of the log's facts would not give in order. `trial()` copies it to try a fact on; a fact that rests on an unfinished one is refused there as `fact-unfinished`, not answered.

A run about to do costly work calls `ctx.beforeWork()`. The engine stops it there if what it has read so far may still change, and starts it again once that is settled. A derivation that is already answered does not call it. Facts expected to change nothing (`keep`) do not count, so long runs go on beside each other. Where a trusted claim of the step does not hold on what was read, it calls `ctx.beforeWork(true)`: its author claimed it at the fact's turn, so the run waits for every fact before it and takes the claim then.

## What a long run holds up

A device's own long run is in its fold from the moment it is sent, so nothing else may wait for it:

- **Its author waits for its outcome, and nobody else does.** A sync, and an entry that a peer brings, are done once everything is shown except facts that are unfinished writes of this device or rest on one (`DomainFoldEngine.restsOn`).
- **What the fold cannot take makes it stop, not the program.** A member admitted meanwhile, or an entry that belongs before folded ones, needs a new fold. The old one stops at its first unfinished fact once only such writes are left (`halt`), and what was finished stays shown. The derivation goes on in the device's `DerivationTable`, and the new fold takes its answer: the program runs once.
- **A fold that goes back** over entries readers already see is shown once it has folded the last of them, and not only at its end.

A fact another device wrote is still waited for where this device has to run it itself. Where it trusts the author, it leaves the step pending for a while instead.

## Folding again: only what reads something else

A session keeps two folds of a domain: the live one, which it shows, and the final one, which final reads and checkpoints use. So a fact is folded twice, and the live fold goes back whenever an older fact arrives or one is withdrawn. Both take over what a fact came to before (`FoldRow.folded`: what it read, its outcomes, and the states and heads its commit puts in place) wherever all it read is as it was, and run no program. That holds for refused facts too. So after a late fact only those run again that read what it changed, and those that read what these change in turn.

- A session keeps this for the facts that are not final, up to about 16 MB of topic states (`folded-tail.ts`). A full tail takes no more, since the oldest turn final first; in a domain where nothing turns final the oldest go. Whatever is not in it runs again.
- Rights are not among what is noted. When an authority fact arrives, everything dated at or after it is judged and run again. The same goes for a fact whose topics run other programs at the place where a batch settled it.
- A test compares this with a ledger in plain maps (`late-entry.property.test.ts`): the state is that of a fold from the start, and exactly those facts run whose reads differ.

## Topics that a command makes

A binding's name may stand for many topics: every part after the first is `*` (`account/*`, `totals/*/*`). It is no topic itself and has no state. A command on `account/7f…` that nothing else binds uses that binding, found with one lookup however many topics there are. The first accepted command makes the topic, from the state `{}`, if the binding's config lists it in `instanceCommands`.

- **The first use holds up nobody** but the next command on the same topic, and a program that lists all topics or their programs.
- **A refused first use leaves nothing:** no topic, no program, no last write.
- **Bound anew**, all topics it made that still ran its last program run the new one from that place on, converted where the binding has migrations. One that was upgraded by itself keeps its own, and so does one that has a binding of its own.

## Batch programs

A batch program ([BATCH_PROGRAMS.md](BATCH_PROGRAMS.md)) says from a command's bytes alone which topics it reads, writes or adds to, and is called with many commands at once. A fact has at most one such command. Alone it runs together with its neighbours; beside commands of other programs, see below. The fold gives neighbours to the program together, in the log's order, also when they use the same topics; only what a fact expects of a last write, or another program's unfinished fact on one of its topics, makes it wait for the next call.

- **What a command read** are the states of the topics it reads and writes. Where those are the same after an older fact arrived, its result is taken over like any other. What it only adds to is not among them.
- **Adds are kept beside the state** (`TopicTree`), and merged when a later command reads the topic, or when a root is made. A payment never waits because its payee was just paid by somebody else, and an account that every payment adds to is merged once for many.
- **A refused command may change topics** (a fee). It is nobody's last write.
- **A topic whose last row went** is as one that never was.
- **Beside commands of other programs** (a payment and what it is for) all of them count, or none. The batch program's command runs last, wherever it stands, so where another one refuses, the program has done no work for nothing.
  Where the program itself refuses and takes a fee, the fee stays and the rest is dropped: its outcome has the program's reason, the others `ATOMIC_FACT_ROLLED_BACK`. The program decides who may do its part, the log's `write` who may do the others.
  A reducer finds the payment's bytes in `tx.updates`, as hex. What it writes on the strength of them stands only if the program accepted them.
- Refused before the program runs: more than one command for such programs in a fact (`topic:one_command`), a topic of the part that the bytes don't name (`topic:not_named`), a topic that isn't bound to this program (`topic:other_program`), more fuel than the author has (`FACT_FUEL_EXCEEDED`), bytes to which the program finds no end (`program:work_limit`).
- Programs that run once for each command see none of these topics, and none can apply to one.

## Derived applies

A program may send commands to other topics of its domain with the write it is handling: `applies: [{ topic, commands: [{ command, arguments }, ...] }, ...]` beside `ok` and `state`. Right after the part, the fold runs each named topic once, with the command `applyFrom` and the input `{ command: 'applyFrom', arguments: { commands } }`, in the order the topics are first named. That happens in the same fact, with the part's meter, seals and postconditions. The part's outcome covers its applies.

- **The author's rights count,** as for a direct write: they need `write` on each topic.
- **A topic says whose commands it takes:** `config.takesFrom` of its binding lists topics (`releases`) or templates (`procs/*`). Without it a topic takes none (`APPLY_NOT_TAKEN:<topic>`). Otherwise any program somebody runs could write anywhere they may.
- **`tx.from` says who sent them:** `{ topic, program, opId }`, the program by its hash, and the id of the command that sent them. Only the fold sets it, and it is missing in every other call. What a program keeps to say what made a thing names `tx.from.opId`, and its own `tx.opId` where nobody sent the command: the `opId` of a file on a drive (`chronolog/vfs`) and of a ref in a repository (`chronolog/source`) is that of the run that wrote it.
- **A trial says what would be sent:** the outcomes of `simulate`, and of `submit` on a local branch, have `applies` as the fold handed it on. A write in a log has none in its outcome, and nothing keeps it.
- **Only the fold hands them over.** An entry that names `applyFrom` itself, as its command or in its input, is refused (`APPLY_ONLY_BY_FOLD:<topic>`).
- **Nothing is left in the state.** What is sent exists only in this call, so nobody can apply it a second time, whatever they call their request. What has to wait for days, like a proposal, stays in the state as a thing of its own: the approving command names it by its hash, sends it once and marks it as done.
- **One step far:** a topic that takes commands sends none on (`APPLY_NOT_FINAL`), so programs can't call each other in a circle. A part names at most 64 topics (`APPLY_INVALID`), and what it returns has the size and depth of any answer (16 MiB, 32 levels).
 If an apply refuses, the part is refused with the apply's reason and the topic's name (`vfs:path_is_dir: topic vfs`), and the fact rolls back as usual. There are no extra outcome indexes or receipts.

The write set of a fact is therefore exact once it has run: its signed parts and their applies. The signed write set is exact before it runs: the parts. Nothing is guessed from command text.

The apply happens at the run's position. That is the only position every replica derives without new protocol state. Optimistic concurrency control comes from the scheduler: a run whose reads changed before its turn runs again at its turn. It is not refused. So a run and its cross-topic writes stay atomic. This differs from the "run plus deferred apply" variant. That variant needs a deterministic later apply position. See Not yet below.

## Executing a run once (`DerivationTable`)

A derivation answer is identified by its derivation and its read set, as claims already are. If no answer exists for a request's exact context, the table reuses an earlier executed answer of the same derivation (same inputs, intent and time) whose recorded read set is still valid in the new context (`validateWasiProcV3Reads`). A run folded provisionally and then folded again after unrelated drive writes, a run that did not stand, and a submit after a simulation all run the program once.

A table keeps the 2,048 answers used last in memory (`keptAnswers`). Of older ones it keeps the roots and how each was obtained, with the request of those taken from claims or proofs, which may still be checked. Asked for again, an answer is read from the store; if the store has lost it, the step runs again.

A one-shot `wasi-proc-v3` run that is refused or crashes names what it had read by then, as any other: files that were not there, listings, log queries, accounts, and what its children read. A read set that is empty is `pure: true` when nothing was read.

A run may read more than a read set holds (64 KiB, about 700 files). Its read set then names the drive in place of paths and listings: `{ drive, log, users?, pure: false }`, with the hash of the drive's tree. It holds where the drive is the same and the queries and accounts answer the same; any change on the drive runs the program again. Where the queries alone are too many, it is `{ pure: false }`, which holds for no other context.

## OS commands (chronolog-os, Tendriller)

A run is signed and submitted at once (submit-first). Its only part is `os/<name> run`, and its local provisional fold gives the user's result. `writes` is a capability, not a declaration. It lists the topics the program may stage writes to, as one stable set per caller, so a simulation and its submit hit the same memo. The OS reducer returns in `applies` what the run wrote, for the drive and for each topic, and those topics name it in `takesFrom`. Commands that a heuristic classifies as read-only (`ls`, `cat`, `grep`, and similar) run as a simulation that is never logged. If one of them turns out to write, it is submitted with the same operation ID and author time, and the submit reuses the simulation's run. Regex write-topic inference and the `.w` retry are gone.

## Results (`result`, `keep`)

A command may answer with a `result`: plain data, at most 1 MiB (`RESULT_TOO_LARGE`). It is part of the write's outcome (`getOutcome`, and the outcomes of `simulate` and of a branch's `submit`), and the topic keeps the newest of them: 32, or the binding's `config.results` (0 to 4,096). Kept results are committed in the domain's state root and carried by checkpoints, so every replica holds the same ones.

Text a program makes is kept as UTF-8 can carry it, in the state and in results, object keys too: half of an emoji (`title.slice(0, 80)` can leave one) becomes U+FFFD. Every other character stays, U+FEFF at the start of a text included. A write that makes two keys of one object the same this way is refused with `vm:invalid_output`.

A command that returns `keep: true` leaves its topic's state as it was. Such commands do not conflict, so any number of them on one topic run at once. Results are added in log order at commit.

No command can read the results its topic keeps, which is what lets them commute. A later update of the same write can read what an earlier one answered, with `ctx.resultOf(i)` (`i` is its place in `tx.updates`). Applications read them with `app.results(topic, { limit })` or through the program's own `query`, where `ctx.results()` gives them oldest first. In a `reduce`, and in a query a program asks, `ctx.results()` is `null`.

The OS topic (chronolog-os `os/<name>`) answers each run this way. A run that creates no account, needs no root and writes no file or staged topic keeps the state, so runs on one OS go on at once.

## Not yet

- Key-level sets for other state: runs that write the drive conflict on it (the memo still runs each once), and the scheduler tracks the drive as one topic.
- A deferred apply at a later deterministic position, refused under optimistic concurrency control. This needs that position defined in the protocol and in its models.

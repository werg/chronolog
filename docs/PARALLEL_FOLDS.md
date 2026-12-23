# Parallel folds

A domain fold runs independent facts at the same time. Every replica still ends with the state, outcomes, fuel and receipts of folding the facts one by one in log order, whatever the schedule. This page describes how that is kept, and how OS shell commands use it.

## Scheduler (`DomainFoldEngine.fold`)

`fold(rows)` takes facts in any number and from any number of calls, and keeps the unfinished ones in log order. Programs declare nothing about what they touch: the engine notes each key a run reads and writes (a topic's state, a topic's last write, an author's last write) and the run that wrote each key last.

- **Start.** A fact runs as soon as nothing before it that is unfinished is expected to change the topics it writes or assumes. Up to 32 facts run at once, among the oldest 128. It runs on a view of its own: the committed state plus every finished fact before it that stands.
- **Commit.** Facts commit strictly in log order. A run stands only if every key it read still has the version it read; otherwise it runs again. So state, outcomes, fuel and receipts are those of folding one by one.
- **Barriers.** An upgrade, an import, or a command on an unbound topic runs alone, and nothing after it starts before it commits. A program that is not `parallel` waits until it is the oldest.
- **Late facts.** A fact that sorts before unfinished ones takes its place among them, and those that read what it changed run again.

`ahead` is the engine with every finished fact that rests on nothing unfinished. Sessions show it and write from it, so a long command holds up only what depends on it. It never holds a state that some set of the log's facts would not give in order. `trial()` copies it to try a fact on; a fact that rests on an unfinished one is refused there as `fact-unfinished`, not answered.

A run about to do costly work calls `ctx.beforeWork()`. The engine stops it there if what it has read so far may still change, and starts it again once that is settled. A derivation that is already answered does not call it. Facts expected to change nothing (`keep`) do not count, so long runs go on beside each other. Where a trusted claim of the step does not hold on what was read, it calls `ctx.beforeWork(true)`: its author claimed it at the fact's turn, so the run waits for every fact before it and takes the claim then.

## Final facts

A session keeps two folds of a domain: the live one, which it shows, and the final one, which final reads and checkpoints use. When facts turn final under newer ones, the final fold takes over what each came to on the live one (`FoldRow.folded`: the topic states, outcomes and heads its commit puts in place) and runs no program. This holds only while the live fold has the same facts before it, in the same order, and no authority fact, withdrawal or checkpoint since then judges them otherwise. Any other fact runs again. A session keeps this for the oldest facts that are not final, at most 512 of them or 16 MB of topic states (`folded-tail.ts`).

## Derived applies

A reducer part may return `applies: [topic, ...]`. Right after the part, the fold runs `applyFrom { topic: <part topic> }` on each listed topic, as the same author, in the same fact, with the part's meter, seals and postconditions. The author needs `write` on each topic, and each topic must be a bound topic of the domain. The part's outcome covers its applies. If an apply refuses, the part is refused with the apply's reason, and the fact rolls back as usual. There are no extra outcome indexes or receipts.

The write set of a fact is therefore exact once it has run: its signed parts and their applies. The signed write set is exact before it runs: the parts. Nothing is guessed from command text.

The apply happens at the run's position. That is the only position every replica derives without new protocol state. Optimistic concurrency control comes from the scheduler: a run whose reads changed before its turn runs again at its turn. It is not refused. So a run and its cross-topic writes stay atomic. This differs from the "run plus deferred apply" variant. That variant needs a deterministic later apply position. See Not yet below.

## Executing a run once (`DerivationTable`)

A derivation answer is identified by its derivation and its read set, as claims already are. If no answer exists for a request's exact context, the table reuses an earlier executed answer of the same derivation (same inputs, intent and time) whose recorded read set is still valid in the new context (`validateWasiProcV3Reads`). A run folded provisionally and then folded again after unrelated drive writes, a run that did not stand, and a submit after a simulation all run the program once.

A one-shot `wasi-proc-v3` run that is refused or crashes names what it had read by then, as any other: files that were not there, listings, log queries, accounts, and what its children read. A read set that is empty is `pure: true` when nothing was read. One that is empty and `pure: false` does not say what was read, and a refusal with it is never taken for another context, nor from a claim: the program runs again. Chronolog 0.3.5 and before recorded refusals that way.

A run may read more than a read set holds (64 KiB, about 700 files). Its read set then names the drive in place of paths and listings: `{ drive, log, users?, pure: false }`, with the hash of the drive's tree. It holds where the drive is the same and the queries and accounts answer the same; any change on the drive runs the program again. Where the queries alone are too many, it is `{ pure: false }`, which holds for no other context. Chronolog 0.3.5 takes neither form and runs the program itself.

## OS commands (chronolog-os, Tendriller)

A run is signed and submitted at once (submit-first). Its only part is `os/<name> run`, and its local provisional fold gives the user's result. `writes` is a capability, not a declaration. It lists the topics the program may stage writes to, as one stable set per caller, so a simulation and its submit hit the same memo. The OS reducer returns `applies` for the drive when the run wrote files, and for each topic it staged writes to. Commands that a heuristic classifies as read-only (`ls`, `cat`, `grep`, and similar) run as a simulation that is never logged. If one of them turns out to write, it is submitted with the same operation ID and author time, and the submit reuses the simulation's run. Regex write-topic inference and the `.w` retry are gone.

## Results (`result`, `keep`)

A command may answer with a `result`: plain data, at most 1 MiB (`RESULT_TOO_LARGE`). It is part of the write's outcome (`getOutcome`, and the outcomes of `simulate` and of a branch's `submit`), and the topic keeps the newest of them: 32, or the binding's `config.results` (0 to 4,096). Kept results are committed in the domain's state root and carried by checkpoints, so every replica holds the same ones.

Text a program makes is kept as UTF-8 can carry it, in the state and in results, object keys too: half of an emoji (`title.slice(0, 80)` can leave one) becomes U+FFFD. Every other character stays, U+FEFF at the start of a text included. A write that makes two keys of one object the same this way is refused with `vm:invalid_output`.

A command that returns `keep: true` leaves its topic's state as it was. Such commands do not conflict, so any number of them on one topic run at once. Results are added in log order at commit.

No command can read the results its topic keeps, which is what lets them commute. A later update of the same write can read what an earlier one answered, with `ctx.resultOf(i)` (`i` is its place in `tx.updates`). Applications read them with `app.results(topic, { limit })` or through the program's own `query`, where `ctx.results()` gives them oldest first. In a `reduce`, and in a query a program asks, `ctx.results()` is `null`.

The OS topic (chronolog-os `os/<name>`) answers each run this way. A run that creates no account, needs no root and writes no file or staged topic keeps the state, so runs on one OS go on at once.

## Not yet

- Key-level sets for other state: runs that write the drive conflict on it (the memo still runs each once), and the scheduler tracks the drive as one topic.
- A deferred apply at a later deterministic position, refused under optimistic concurrency control. This needs that position defined in the protocol and in its models.

# Parallel folds

A domain fold runs independent facts at the same time. Every replica still ends with the state, outcomes, fuel and receipts of folding the facts one by one in log order, whatever the schedule. This page describes how that is kept, and how OS shell commands use it.

## Scheduler (`DomainFoldEngine.#window`)

A window is a run of plain command facts: every part a `command` on a bound topic of the domain. An upgrade, an import or assertion part, an unbound or template topic, or a fact without parts ends it. Within the window each fact is either:

- a **trial**: it runs at once, from the state at the start of the window. A fact is a trial when every program it calls is `parallel`, it has no `assumes`, and none of its topics was claimed by an earlier fact of the window. A program that is also `memoized` (its expensive work is a derivation keyed by its inputs and read set, as page-log programs with a derive host are) is tried even behind an earlier write to its topic: a rerun takes the derivation from the memo.
- **deferred**: it runs at its turn, on the committed state, while later trials go on.

Facts commit in log order. A trial is stale when an earlier fact of the window changed a topic it read or wrote (its declared parts and the topics its derived applies wrote), or any topic once it read the fold heads. A stale trial runs again at its turn. A conflicting fact therefore no longer ends the window: it waits for its turn and the facts after it still run.

Fuel is exact. A trial records `need`, the largest `fuel used by its earlier parts + part budget` among the statement gas checks it passed. At its turn, with statement fuel `F`, it commits only if `F + need <= perStatementMaxFuel`: then every check it passed passes on `F`, every check it failed fails on `F`, and its outcomes and fuel equal the serial ones. Otherwise it runs again at its turn. The window has no fuel gate and no fixed cap of 8. It ends after 32 trials or 128 facts, constants chosen for memory. Results do not depend on them.

## Derived applies

A reducer part may return `applies: [topic, ...]`. Right after the part, the fold runs `applyFrom { topic: <part topic> }` on each listed topic, as the same author, in the same fact, with the part's meter, seals and postconditions. The author needs `write` on each topic, and each topic must be a bound topic of the domain. The part's outcome covers its applies. If an apply refuses, the part is refused with the apply's reason, and the fact rolls back as usual. There are no extra outcome indexes or receipts.

The write set of a fact is therefore exact once it has run: its signed parts and their applies. The signed write set is exact before it runs: the parts. Nothing is guessed from command text.

The apply happens at the run's position. That is the only position every replica derives without new protocol state. Optimistic concurrency control comes from the scheduler: a run whose reads changed before its turn runs again at its turn. It is not refused. So a run and its cross-topic writes stay atomic. This differs from the "run plus deferred apply" variant. That variant needs a deterministic later apply position. See Not yet below.

## Executing a run once (`DerivationTable`)

A derivation answer is identified by its derivation and its read set, as claims already are. If no answer exists for a request's exact context, the table reuses an earlier executed answer of the same derivation (same inputs, intent and time) whose recorded read set is still valid in the new context (`validateWasiProcV3Reads`). A run folded provisionally and then folded again after unrelated drive writes, a stale trial's rerun, and a submit after a simulation all run the program once.

## OS commands (chronolog-os, Tendriller)

A run is signed and submitted at once (submit-first). Its only part is `os/<name> run`, and its local provisional fold gives the user's result. `writes` is a capability, not a declaration. It lists the topics the program may stage writes to, as one stable set per caller, so a simulation and its submit hit the same memo. The OS reducer returns `applies` for the drive when the run wrote files, and for each topic it staged writes to. Commands that a heuristic classifies as read-only (`ls`, `cat`, `grep`, and similar) run as a simulation that is never logged. If one of them turns out to write, it is submitted with the same operation ID and author time, and the submit reuses the simulation's run. Regex write-topic inference and the `.w` retry are gone.

## Slots (`DomainProgram.slots`)

A program may declare fields of its state as slots: lists of per-operation records it keeps the newest `n` of (a page-log binding's `config.slots`, as `{ results: 32 }`). The fold hands `reduce` the state without its slots, so no reducer reads them, and adds the records a part returns in `append`. A part that returns `keep: true` leaves the rest of its state as it was.

The scheduler's reads and writes name a slots topic in two parts: the rest of its state (the topic) and its slots (`slotKey`). A part's reduce reads only the rest. A whole read of the topic (`ctx.topic`, `readTopic`, a derived apply's source) reads both. A part that kept the rest writes only the slots. Appends commute, so a trial is never stale for slots another fact appended to; it is stale, as before, when what it read changed. At its commit a slots write is merged into the topic's state as committed then: the rest is the trial's (or, after `keep`, the current one), and its records follow those of the facts committed before it, cut to `n`. Serially that is the state the part staged. Each fact's commit of a slots topic still sets the topic's last write (`ctx.topicLastOpId`).

`APPEND_INVALID` refuses an append to an undeclared field or of more than 64 records, `APPEND_UNDECLARED` an append from a program without slots, and `SLOT_IN_STATE` a returned state that carries a slot.

The OS topic (chronolog-os `os/<name>`) keeps its `results` as a slot. A run that creates no account, needs no root and writes no file or staged topic only appends its result, so runs on one OS commit from their trials in log order. A run that writes the drive still writes it, and changes `driveOutput`, as before.

## Not yet

- Key-level sets for other state: runs that write the drive conflict on it (the memo still runs each once), and the scheduler tracks the drive as one topic.
- A deferred apply at a later deterministic position, refused under optimistic concurrency control. This needs that position defined in the protocol and in its models.

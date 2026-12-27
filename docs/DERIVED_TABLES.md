# Derived tables

A design with a prototype, written 2026-12-27. [`tables.ts`](../packages/datalog/src/tables.ts) has the tables, the reads and the bounds, with tests and a benchmark. **The fold doesn't use it yet:** what is said below about commands, fuel and checkpoints is how it is to be built in.

Many answers rest on many topics: all processes below this one, all open orders of a shop, whether some process still uses a package. Today a reducer reads each of those topics, and runs again when any of them changes. Or somebody keeps a list of their own and has to
keep it right.

**A derived table is written as rules.** A topic says which rows follow from the states of the topics below it. Chronolog keeps the rows up, and reducers of the same domain look things up in them. It is the engine that rights are kept up with ([DATALOG_SPEC.md](DATALOG_SPEC.md)).

## What a topic declares

```js
tables: {
  rules: `
    relation proc(pid, parent) base;
    relation below(pid, top) derived;
    below(P, Q) :- proc(P, Q), Q != null.
    below(P, R) :- below(Q, R), proc(P, Q).`,
  from: { proc: { topic: 'os/procs/*', columns: ['$topic', 'parent'] } },
  maxRows: 10_000,
}
```

- **It stands in the topic's binding,** beside `config.exports`, so it is data and changes with the program.
- **`from` says where given rows come from:** a topic or a family, the way into its state (`at`), and what each column takes: a field, the topic's name (`$topic`), or the key and value of an entry (`$key`, `$value`). There is no new kind of storage. The rows are read off the states that
  are there.
- **A topic's tables cover itself and what is below it,** in its own domain. So a table is found by the topic's name and its own, and nobody declares something over a branch that isn't theirs.
- **Values are texts, integers, `true`, `false` and `null`.** An entry with anything else in one of the columns is no row. Otherwise whoever writes one topic could break a table over a thousand.
- Refused when it is bound (`checkTables`): whatever `analyzeProgram` refuses, rules for which a small change means a walk through a whole relation, rules that make values instead of passing them on, more than 64 rules, or more than four relations joined in one. Aggregates are refused too, for now.

## Reading

```js
const all = ctx.table('os', 'below', { top: 'os/procs/7' })   // [{ pid, top }, ...]
```

- **A reducer sees the tables as they are before its write,** as it sees other topics.
- **What is noted is the question and its answer.** Before a run counts, the same question is asked again at the place where the command came to stand. Only if the answer is another one does the command run again. If none of its rows changed the engine still has the same array, and
  that is one comparison. A process that starts elsewhere disturbs nobody.
- The declaration is noted as well, so a new version of it counts as a change.
- Rows come in one order on every device.
- **Pages** ask the same way as they ask any query. No view stands on one device alone.

This fits what the fold does now ([PARALLEL_FOLDS.md](PARALLEL_FOLDS.md)): `run.reads` keeps what each key read as, and `valueIn` says how it reads now. A question to a table is one more kind of key.

## Keeping up

**Tables follow from the states alone.** `moveTo(states)` takes them from one moment to any other: it asks which topics differ (`TopicState.changedSince`, whose work goes by what changed), compares only what the columns take of these, and gives the engine the rows that went
and came. An older entry that arrives, a branch, a change taken back: all are the same call, with the difference the other way round. Nothing is copied per command.

- **It is done when somebody asks,** for all writes since the last time at once. Tables that nobody reads cost nothing.
- **A topic with one large map is gone through at each change of it,** since a reducer gives its state back as a copy. That costs about as much as finding the topic's changed parts does already. For a large collection each entry is better a topic of its own, as it is for writes side by side.
- The rows of a batch program (`TopicTree`) can be a source as well. Their trees tell what differs without going through them. The prototype doesn't have that.

## Fuel, and too many rows

What the engine did can't be charged, since it depends on what a device had before. What can be charged follows from the states:

- **A lookup costs one, and one for each row it gives.** Whoever asks pays.
- **A write costs one for each given row that it changes** (`rowsChanged`). It follows from the state of the written topic before and after, and from nothing else.
- **What a write changes in derived rows is not charged to it.** It can be counted, and all devices count the same (`moveTo` gives the number). But the number depends on everything else in the table, so to know it, each write would have to wait for the one before. That would put all writers
  below the topic in one row.

So something has to bound what one write may cause, and it is these:

- **`maxRows`** bounds each relation: 10,000 where nothing is said, and 100,000 at most. Whoever declares the table chooses it. Whether a relation has more depends on the states alone, never on the way there.
- **A table that is too large answers nothing.** Whoever asks is refused, with a code that says which table. The writes stand. If they were refused instead, each would have to look at the table, and all would stand in one row again. As soon as there are fewer rows it answers again.
- **A rule's work is bound to rows.** Each join goes on from what it has by a shared value, so no rule goes through all pairs.

What is left is work without rows: two relations with ten thousand rows each that share one value make a hundred million pairs, from which a third may let nothing pass. The bound on joins makes this rare and doesn't exclude it. See below.

## A cold device

Tables aren't in the state's hash and not in a checkpoint. A device makes them from the states at the checkpoint, not from the history, when somebody first asks. It pays:

- the states of all topics that the tables take rows from. They are parts of the state tree, which a device otherwise loads only when it needs them. This is the larger part, over a slow line by far.
- one evaluation: about 10 µs a row on a busy machine, so 0.5 s for 10,000 processes with 59,000 rows ([figures](#figures)).

A device that folds keeps its tables in memory beside its states. Whether it should also store them, so that a warm start needs no evaluation, is a matter for when one is that large. They would be its own, so they need no proof.

**Private domains.** The rows are read off states that only the domain's readers can open, and nothing about them is sent, stored or signed elsewhere. Whoever folds the domain has the tables, and nobody else. A table never takes rows from another domain: a topic below that has a domain of its own isn't
among the states.

**What others check from evidence can't read tables.** A row of a state is shown by a path in the tree. That a derived answer is complete can't be shown so: one would need all rows it might have come from. So a ledger's commands and runs that are to be proved go on reading rows.

## No circles

A write is before the table and a read after it, so one command never waits for itself. Tables take rows from states and not from other tables.

Messages between topics are another matter: those that count with one write may form no circle ([ONE_TREE.md](ONE_TREE.md)). That is the check that rules have for `not`, so it is the same code. `topicLayers(arrows)` gives the layers in which topics run, each after all that send to it, or throws a `CircleError`:

```
topicLayers([{ from: 'shop', to: 'procs/*' }, { from: 'procs/7', to: 'shop' }])
CIRCLE: shop -> procs/* -> shop
```

A family and each name that fits it are one place, so a family that sends to itself is a circle.

## Figures

`npx tsx bench/datalog.bench.ts tables`, on dgx (ARM, other work beside it), Node 24. Each process is a topic with its parent and its owner. The tables are all pairs of a process and one above it, and processes by owner. *Wide*: ten to a parent. *Deep*: long chains.

| | 10,000 wide | 10,000 deep | 100,000 wide | 100,000 deep |
| --- | --- | --- | --- | --- |
| Rows, given and derived | 58,766 | 274,950 | 687,655 | 999,960 |
| All from nothing | 0.4–0.6 s | 2.4–3.2 s | 5.7–6.7 s | 11–11.5 s |
| One process more | 0.05–0.11 ms | 0.05 ms | 0.04–0.07 ms | 0.03–0.07 ms |
| One without children moved (rows changed) | 0.09 ms (6) | 0.3–0.7 ms (52) | 0.06–0.11 ms (7) | 0.1 ms (12) |
| One with some below it moved (rows changed) | 5 ms (224) | 5 ms (554) | 65–69 ms (2,224) | 0.3–0.5 ms (37) |
| A change that no rule reads | 0.01 ms | 0.01–0.02 ms | 0.01 ms | 0.01–0.04 ms |
| Lookup: all above one | 0.01 ms | 0.02 ms | 0.01 ms | 0.01 ms |
| Lookup: all below one (rows) | 0.03–0.06 ms (110) | 0.005 ms (23) | 0.15–0.46 ms (1,110) | 0.001 ms (6) |
| Asking whether an answer still stands | 0.002 ms | 0.002 ms | under 0.001 ms | under 0.001 ms |

Two runs, one after the other. The machine was busy: on a quieter one the first evaluation took less than half as long, and the rest about half. *Deep* has chains of fifty at 10,000 and of fifteen at 100,000. A row takes 0.5 to 0.8 kB of memory. The three larger ones have more rows than a topic can declare, to show how it grows.

- **What a change costs goes by the rows it changes,** not by how many there are. At 100,000 processes one more costs what it costs at 10,000.
- **Moving a branch is dearer than its rows say,** about 30 µs for each. The engine takes out all that may have lost its ground, looks what else still holds it, and puts the new in.
- **The number of rows is what counts, not the number of topics.** All pairs of a chain grow with the square of its length: 100,000 processes in chains of fifty have 2.6 million, and no topic can declare that.

## Not settled

1. **Who pays for derived rows.** One write can change as many as `maxRows` allows: moving a process with 1,000 below it, eleven deep, changes about 11,000. The recommendation is above: given rows are charged, the rest is bounded. The other way is to say in the declaration that its writers go in one row and pay all.
2. **Joins without rows.** A bound on the pairs one rule looks at would have to be a number that all devices agree on, such as the size of a join by a fixed order of the atoms, which is work of its own. Until there is one, a device that gives up on a table is a device that failed, and never a refusal.
3. **Counts.** `count` and `sum` per key are what pages want most. Today a layer that has one is made anew when anything it reads changes, so tables refuse it. Keeping them up by adding and taking away is a small addition to the engine. `min` and `max` need an ordered set for when the least one goes.
4. **Rows from beside,** not only from below. A topic can read any other in its domain, so nothing is given away. But a table over somebody else's topics costs their writers fuel. Perhaps it should be the topic above both that declares it.
5. **A write that keeps a table too large** stops all who read it, and each of them makes the device try once more. The table should remember for which states it was too large. A bound per source topic (`maxRows` for each) would keep one child from filling it.
6. **Time.** Rules have no clock. A row with an end has to be compared when it is looked up, as rights are.
7. **Rights as such a table.** They use the engine already, over registers instead of topics, and are kept up at every entry. Once the root is a topic like others its grants could be a `from`. What a lookup does with time, cuts and accounts stays code (`can`).

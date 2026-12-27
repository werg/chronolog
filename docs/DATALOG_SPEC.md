# The rule language

`@chronolog/datalog` ([packages/datalog/src](../packages/datalog/src/index.ts)) is a small Datalog: rules say which rows follow from others. Who may do what in a log is written in it
([AUTHORITY_MODEL.md](AUTHORITY_MODEL.md)): the standard rules are [`standard-authority.ts`](../packages/datalog/src/standard-authority.ts), and a page may bind rules of its own (`authority_rules`).

- **What rules come to is a function of the rows given,** whatever came first and whatever was taken back on the way. Every device has the same rows, so rights need no vote.
- **Every program ends.** One that might not is refused before it runs.
- **There is one engine** (`IncrementalDatalogViews`). It keeps what is derived up with what changes. Beside it stands `evaluateReference`, a few lines that say what a program means by trying everything again until nothing new comes. No product calls it:
  tests compare the engine with it.

## Values

| Kind | | Written |
| --- | --- | --- |
| `null` | | `null` |
| `bool` | | `true`, `false` |
| `int` | of any size | `42` |
| `float` | 64 bits. `-0.0` is `0.0`, and there is one `NaN` | `1.5`, `2e3` |
| `string` | well-formed Unicode | `"text"`, or a bare name in small letters: `write` |
| `bytes` | | `hex:00ff` |
| `record` | fields by name | `{ kind: "a", n: 1 }` |

Two values are equal when kind and content are: `1` is not `1.0`. `<`, `<=`, `>`, `>=`, `min` and `max` compare numbers of one kind, texts or bytes. Of anything else, and of `NaN`, they are not true. All values together have one order (`compareValues`): by kind
as in the table, texts by their UTF-8 bytes, records by their sorted fields. Rows come out of a lookup in that order. `encodeTuple` writes a row as canonical CBOR, which is what `hash(...)` and ties in `rank` go by.

## Programs

```
relation member(group, who) base;
relation inside(group, who) derived ingress;

member("staff", "ada").

inside(G, W) :- member(G, W).
inside(G, W) :- member(G, H), inside(H, W), not barred(W).
```

A program is declarations, facts and rules, each ended by `.` or `;`. Comments are `//` and `/* */`. Names with a capital are variables, `_` is anything. `:-` may be written `<-`.

- **`relation name(columns) base`**: its rows are given from outside. `derived`: rules make them. `ingress`: it has to be kept up by what changes (below). Declaring is optional, and a relation that no rule makes is given.
- **A body** is a list of these, all of which have to hold:

| | |
| --- | --- |
| `edge(X, Y)` | a row |
| `not edge(X, Y)`, `! edge(X, Y)` | no such row |
| `X = expression`, `X == Y`, `!=`, `<`, `<=`, `>`, `>=` | |
| `N = count(X : body)`, also `sum`, `min`, `max` | over all ways to fill in the inner body. `count` counts different rows. `sum` of nothing is 0, `min` and `max` of nothing hold for nothing |
| `count(X : body) >= 2` | the same, compared at once |
| `rank(Key, Order, N)`, `rank(Key, Order, N : body)` | `N` is the place from 1 among those with the same key, by `Order`, then by the canonical bytes of everything bound |

- **Expressions**: `+ - * / %` on numbers of one kind (a division by zero has no value), `R.field`, `field(R, "name")`, `bucket(Time, Window)` (the time divided by the window, rounded down), `min_val`, `max_val`, `hash`, `len`, `concat`, records and tuples. Where an
  expression has no value, the rule finds nothing.

Nesting goes 256 deep at most (`MAX_PARSE_DEPTH`), on every device. Rules ask the host nothing: `attests`, `derives`, `suite_check` and `predicate` can't be names of relations, so nobody takes an empty relation for a check.

## What is refused before it runs

`analyzeProgram` throws, and binding such rules in a log is refused:

- **A variable that nothing binds** in a head, a `not`, a comparison or an aggregate (`SafetyError`), and a relation used with two numbers of columns, declared twice, or declared `base` with a rule that makes rows of it (`BASE_WITH_RULE`).
- **Recursion through `not`, an aggregate or `rank`** (`StratificationError`). What these say depends on a relation being complete. The message names the circle: `odd -> even -> odd`.
- **Recursion that makes new values** (`UNBOUNDED_RECURSION`). A rule that reads its own layer may only pass on what an atom gives it. So there are finitely many rows, and every program ends.

**Layers.** Relations that need each other are one layer, and each layer comes after those it reads. `layersOf` does it, for relations and for anything else with arrows between names: `topicLayers` asks the same of topics that send to one another, where a family
(`procs/*`) and every name that fits it are one place, and an arrow within one place is a circle (`CircleError`, which names it).

**`ingress`.** Such a relation, and whatever it is made of, can't have a rule for which a small change means a walk through a whole relation: atoms that share no variable (`CARTESIAN_JOIN`), a `not` with an open argument (`UNKEYED_NEGATION`), an aggregate over all of a
relation (`SCANNING_AGGREGATE`), or a window that slides with the time instead of a `bucket` (`UNBOUNDED_WINDOW_SCAN`). `ingressValid` and `ingressViolations` say so, and the rights of a log refuse rules that aren't.

## How it is kept up

`applyDeltaSync({ retractions, inserts })` changes given rows, first out, then in, and gives what every relation gained and lost. For each layer whose relations changed below:

1. Rows that may have lost their ground are found and taken out: those that a rule made with a row that is gone, or because a row was missing that has come.
2. Those that some rule still makes are put back.
3. What new rows lead to is added, by joining only new rows with the rest, until nothing new comes.

A layer with an aggregate or `rank` is made anew when something it reads changed, and only the difference goes on. All other layers aren't touched. Relations that didn't change are the same objects as before, and so is what a lookup gave whose rows didn't change.

A change that fails leaves everything as it was. With `maxRows`, a relation that would have more rows fails so (`TooManyRowsError`), and whether it does depends on the rows given alone.

**What it costs can't be charged.** `work` counts the rows that the engine looked at, made and took out. The engine's way depends on what it had before, so this differs between devices with the same rows: it is for tests and benchmarks. What can be charged is what
two devices agree on, the rows that a change adds and takes away and the rows that a lookup gives ([DERIVED_TABLES.md](DERIVED_TABLES.md)).

## Checked by

- [`datalog.test.ts`](../packages/datalog/src/datalog.test.ts): the language, every refusal, layers and circles, and that the work of a change goes by the change.
- [`datalog-incremental-differential.test.ts`](../packages/verify/src/datalog-incremental-differential.test.ts): random programs with random changes, after each of which the engine has exactly the rows of `evaluateReference`.
- [`authority-incremental.property.test.ts`](../packages/verify/src/authority-incremental.property.test.ts): the same for the rights of a log.
- `npx tsx bench/datalog.bench.ts`: what rights and tables cost.
